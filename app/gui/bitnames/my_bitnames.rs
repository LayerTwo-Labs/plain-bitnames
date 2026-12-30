use eframe::egui;
use plain_bitnames::types::{
    BitNameSeqId, OutPoint, Txid,
    name::{
        Destination, Friend, FriendChange, NameOp, PendingKind, UnitsNeeded,
    },
    wallet::NameRole,
};
use plain_bitnames_app_rpc_api::names::{MyBitName, NameAlert, SendResult};
use strum::{EnumIter, IntoEnumIterator as _};

use super::{
    details,
    forms::{
        Cached, FRIENDS_HINT, OWNER_HINT, Outcome, PayloadForm, parse_btc,
        parse_friends, parse_name, parse_owner, text_field, units_dropdown,
    },
};
use crate::{app::App, gui::util::UiExt};

#[derive(
    Clone, Copy, Debug, Default, EnumIter, Eq, PartialEq, strum::Display,
)]
enum Action {
    #[default]
    #[strum(to_string = "Spend coins")]
    Spend,
    #[strum(to_string = "Spend savings")]
    SpendSavings,
    #[strum(to_string = "Complete a withdrawal from savings")]
    CompleteWithdrawal,
    #[strum(to_string = "Cancel withdrawals from savings")]
    CancelWithdrawals,
    #[strum(to_string = "Set payload")]
    SetPayload,
    #[strum(to_string = "Set first friends, and lock")]
    SetFirstFriends,
    #[strum(to_string = "Change friends")]
    ChangeFriends,
    #[strum(to_string = "Change units needed")]
    ChangeUnitsNeeded,
    #[strum(to_string = "Change vault")]
    ChangeVault,
    #[strum(to_string = "Change owner")]
    ChangeOwner,
    #[strum(to_string = "Change name")]
    ChangeName,
    #[strum(to_string = "Cancel a pending change")]
    CancelChange,
    #[strum(to_string = "Unlock")]
    Unlock,
    #[strum(to_string = "Lock")]
    Lock,
    #[strum(to_string = "Friend or vault: mark as Compromised")]
    Mark,
    #[strum(to_string = "Friend or vault: withdraw a mark")]
    WithdrawMark,
    #[strum(to_string = "Friend: help with a recovery")]
    SignRecovery,
    #[strum(to_string = "Friend: take back help with a recovery")]
    WithdrawRecovery,
    #[strum(to_string = "Vault: clear marks")]
    ClearMarks,
    #[strum(to_string = "Vault: stop recoveries")]
    StopRecovery,
    #[strum(to_string = "Vault: replace the owner at once")]
    VaultReset,
}

const PENDING_KINDS: [(PendingKind, &str); 5] = [
    (PendingKind::Unlock, "Unlock"),
    (PendingKind::Owner, "Owner"),
    (PendingKind::Vault, "Vault"),
    (PendingKind::UnitsNeeded, "Units needed"),
    (PendingKind::Name, "Name"),
];

#[derive(Debug)]
struct ActionForm {
    action: Action,
    fee: String,
    owner: String,
    vault: String,
    friends: String,
    remove: String,
    new_name: String,
    dest: String,
    amount: String,
    /// Friend or vault that signs
    by: Option<BitNameSeqId>,
    /// Skip the wait
    fast: bool,
    units_needed: UnitsNeeded,
    pending: PendingKind,
    coin: Option<OutPoint>,
    payload: PayloadForm,
}

impl ActionForm {
    fn new(name: &MyBitName) -> Self {
        let row = &name.details.info.row;
        Self {
            action: if name.role == NameRole::VaultOrFriend {
                Action::Mark
            } else {
                Action::default()
            },
            fee: String::new(),
            owner: String::new(),
            vault: String::new(),
            friends: String::new(),
            remove: String::new(),
            new_name: String::new(),
            dest: String::new(),
            amount: String::new(),
            by: None,
            fast: false,
            units_needed: row.status.units_needed,
            pending: PendingKind::Unlock,
            coin: None,
            payload: name
                .details
                .payload
                .as_ref()
                .map(PayloadForm::from)
                .unwrap_or_default(),
        }
    }

    fn show_by(&mut self, app: &App, ui: &mut egui::Ui, name: &MyBitName) {
        let row = &name.details.info.row;
        ui.horizontal(|ui| {
            ui.add_sized((140., 18.), egui::Label::new("Sign as"));
            let selected = self
                .by
                .map(|by| app.label(by).to_string())
                .unwrap_or_default();
            egui::ComboBox::from_id_salt("sign_as")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    let friends = row.friends.iter().map(|friend| friend.id);
                    for id in friends.chain(row.vault) {
                        ui.selectable_value(
                            &mut self.by,
                            Some(id),
                            app.label(id).to_string(),
                        );
                    }
                });
        });
    }

    fn show(&mut self, app: &App, ui: &mut egui::Ui, name: &MyBitName) {
        egui::ComboBox::from_id_salt("bitname_action")
            .selected_text(self.action.to_string())
            .width(300.)
            .show_ui(ui, |ui| {
                for action in Action::iter() {
                    ui.selectable_value(
                        &mut self.action,
                        action,
                        action.to_string(),
                    );
                }
            });
        let deepest_vault = "Skip the wait: the deepest vault signs too";
        match self.action {
            Action::Spend | Action::SpendSavings => {
                text_field(
                    ui,
                    "Pay to",
                    "address, BitName, or alice (savings)",
                    &mut self.dest,
                );
                text_field(ui, "Amount", "BTC", &mut self.amount);
                if self.action == Action::SpendSavings {
                    ui.checkbox(&mut self.fast, deepest_vault);
                }
            }
            Action::CompleteWithdrawal => {
                for coin in &name.details.waiting_withdrawals {
                    ui.radio_value(
                        &mut self.coin,
                        Some(coin.outpoint),
                        format!(
                            "{} sats, ready at mainchain block {}",
                            coin.value_sats, coin.waiting.ready
                        ),
                    );
                }
            }
            Action::SetPayload => self.payload.show(ui),
            Action::SetFirstFriends => {
                text_field(ui, "Friends", FRIENDS_HINT, &mut self.friends);
                text_field(ui, "Vault", "optional BitName", &mut self.vault);
            }
            Action::ChangeFriends => {
                text_field(
                    ui,
                    "Add or change",
                    FRIENDS_HINT,
                    &mut self.friends,
                );
                text_field(ui, "Remove", "alice, bob", &mut self.remove);
            }
            Action::ChangeUnitsNeeded => {
                units_dropdown(ui, &mut self.units_needed);
            }
            Action::ChangeVault => {
                text_field(
                    ui,
                    "New vault",
                    "empty to remove the vault",
                    &mut self.vault,
                );
                ui.checkbox(&mut self.fast, deepest_vault);
            }
            Action::ChangeOwner => {
                text_field(
                    ui,
                    "New owner",
                    "empty for a new key",
                    &mut self.owner,
                )
                .on_hover_text(OWNER_HINT);
                ui.checkbox(
                    &mut self.fast,
                    "Skip the wait: the vault signs too",
                );
            }
            Action::ChangeName => {
                ui.label("Reserve the new name first.");
                text_field(ui, "New name", "alice", &mut self.new_name);
            }
            Action::CancelChange => {
                for (kind, label) in PENDING_KINDS {
                    ui.radio_value(&mut self.pending, kind, label);
                }
            }
            Action::Unlock => {
                ui.checkbox(&mut self.fast, deepest_vault);
            }
            Action::Mark | Action::WithdrawMark | Action::WithdrawRecovery => {
                self.show_by(app, ui, name);
            }
            Action::SignRecovery => {
                self.show_by(app, ui, name);
                text_field(ui, "New owner", OWNER_HINT, &mut self.owner);
            }
            Action::VaultReset => {
                text_field(
                    ui,
                    "New owner",
                    "empty for a new key",
                    &mut self.owner,
                )
                .on_hover_text(OWNER_HINT);
            }
            Action::StopRecovery => {
                text_field(
                    ui,
                    "Recovery for",
                    "empty to stop all of them",
                    &mut self.owner,
                )
                .on_hover_text(OWNER_HINT);
            }
            Action::CancelWithdrawals | Action::Lock | Action::ClearMarks => (),
        }
        text_field(ui, "Fee", "BTC", &mut self.fee);
    }

    fn op(&self, app: &App, id: BitNameSeqId) -> anyhow::Result<NameOp> {
        let by = || {
            self.by.ok_or_else(|| {
                anyhow::anyhow!("choose the friend or vault that signs")
            })
        };
        let owner_or_new = || match parse_owner(app, &self.owner)? {
            Some(owner) => Ok(owner),
            None => app.new_owner().map_err(anyhow::Error::from),
        };
        let op = match self.action {
            Action::SetFirstFriends => NameOp::SetFirstFriends {
                id,
                friends: parse_friends(app, &self.friends)?,
                vault: parse_name(app, &self.vault)?,
            },
            Action::ChangeFriends => {
                let mut changes: Vec<_> = parse_friends(app, &self.friends)?
                    .into_iter()
                    .map(|Friend { id, units }| FriendChange {
                        id,
                        units: Some(units),
                    })
                    .collect();
                for name in self.remove.split(',') {
                    if let Some(id) = parse_name(app, name)? {
                        changes.push(FriendChange { id, units: None });
                    }
                }
                NameOp::ChangeFriends { id, changes }
            }
            Action::ChangeUnitsNeeded => NameOp::ChangeUnitsNeeded {
                id,
                units_needed: self.units_needed,
            },
            Action::ChangeVault => NameOp::ChangeVault {
                id,
                vault: parse_name(app, &self.vault)?,
                with_deepest_vault: self.fast,
            },
            Action::ChangeOwner => NameOp::ChangeOwner {
                id,
                owner: owner_or_new()?,
                with_vault: self.fast,
            },
            Action::CancelChange => NameOp::CancelChange {
                id,
                change: self.pending,
            },
            Action::Unlock => NameOp::Unlock {
                id,
                with_deepest_vault: self.fast,
            },
            Action::Lock => NameOp::Lock { id },
            Action::Mark => NameOp::Mark { id, by: by()? },
            Action::WithdrawMark => NameOp::WithdrawMark { id, by: by()? },
            Action::SignRecovery => NameOp::SignRecovery {
                id,
                by: by()?,
                owner: parse_owner(app, &self.owner)?.ok_or_else(|| {
                    anyhow::anyhow!("enter the new owner key or group")
                })?,
            },
            Action::WithdrawRecovery => {
                NameOp::WithdrawRecovery { id, by: by()? }
            }
            Action::ClearMarks => NameOp::ClearMarks { id },
            Action::StopRecovery => NameOp::StopRecovery {
                id,
                owner: parse_owner(app, &self.owner)?,
            },
            Action::VaultReset => NameOp::VaultReset {
                id,
                owner: owner_or_new()?,
            },
            Action::Spend
            | Action::SpendSavings
            | Action::CompleteWithdrawal
            | Action::CancelWithdrawals
            | Action::SetPayload
            | Action::ChangeName => {
                anyhow::bail!("not a plain operation")
            }
        };
        Ok(op)
    }

    fn send(&self, app: &App, id: BitNameSeqId) -> anyhow::Result<SendResult> {
        let fee = parse_btc(&self.fee)?;
        let res = match self.action {
            Action::Spend | Action::SpendSavings => {
                let savings = self.action == Action::SpendSavings;
                let dest: Destination = self.dest.trim().parse()?;
                let dest = app.resolve_destination(&dest)?.owner;
                app.spend_name_coins(
                    id,
                    savings,
                    &[(dest, parse_btc(&self.amount)?)],
                    fee,
                    savings && self.fast,
                )?
            }
            Action::CompleteWithdrawal => {
                let coin = self.coin.ok_or_else(|| {
                    anyhow::anyhow!("choose a withdrawal to complete")
                })?;
                app.complete_withdrawal(coin, fee)?
            }
            Action::CancelWithdrawals => app.cancel_withdrawals(id, fee)?,
            Action::SetPayload => {
                app.set_payload(id, self.payload.parse()?, None, fee)?
            }
            Action::ChangeName => {
                app.change_name(id, self.new_name.trim(), fee)?
            }
            _ => app.name_op(self.op(app, id)?, fee)?,
        };
        Ok(res)
    }
}

struct Loaded {
    names: Vec<MyBitName>,
    alerts: Vec<NameAlert>,
    /// Transactions of reservations, with the names if they are known
    reservations: Vec<(Txid, Option<String>)>,
}

impl Loaded {
    fn read(app: &App) -> anyhow::Result<Self> {
        let commitments: Vec<_> = app
            .utxos
            .read()
            .values()
            .filter_map(|output| {
                output
                    .reservation_data()
                    .map(|(txid, commitment)| (*txid, *commitment))
            })
            .collect();
        let mut reservations = commitments
            .into_iter()
            .map(|(txid, commitment)| {
                let name = app
                    .wallet
                    .get_bitname_reservation_plaintext(&commitment)?;
                Ok((txid, name))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        reservations.sort_by(|(_, left), (_, right)| left.cmp(right));
        Ok(Self {
            names: app.my_names()?,
            alerts: app.alerts()?,
            reservations,
        })
    }
}

#[derive(Default)]
pub(super) struct MyBitNames {
    loaded: Cached<Loaded>,
    selected: Option<(BitNameSeqId, ActionForm)>,
    outcome: Outcome,
}

impl MyBitNames {
    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        let Some(app) = app else {
            return;
        };
        let loaded = match self.loaded.get(|| Loaded::read(app)) {
            Ok(loaded) => loaded,
            Err(err) => {
                ui.monospace_selectable_multiline(err);
                return;
            }
        };
        let mut sent = false;
        egui::Panel::left("my_bitnames_list")
            .exact_size(300.)
            .resizable(false)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("My BitNames");
                    if loaded.names.is_empty() {
                        ui.label("None yet");
                    }
                    for name in &loaded.names {
                        let id = name.details.info.row.id;
                        let role = match name.role {
                            NameRole::Owner => "",
                            NameRole::Member => ", as a member",
                            NameRole::VaultOrFriend => ", as a guard",
                        };
                        let is_selected = self
                            .selected
                            .as_ref()
                            .is_some_and(|(selected, _)| *selected == id);
                        let text =
                            format!("{}{role}", details::title(&name.details));
                        if ui.selectable_label(is_selected, text).clicked()
                            && !is_selected
                        {
                            self.selected = Some((id, ActionForm::new(name)));
                            self.outcome.clear();
                        }
                    }
                    ui.separator();
                    ui.heading("Reservations");
                    for (txid, name) in &loaded.reservations {
                        match name {
                            Some(name) => ui.label(name),
                            None => ui.monospace_selectable_singleline(
                                true,
                                format!("unknown name, {txid}"),
                            ),
                        };
                    }
                });
            });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for alert in &loaded.alerts {
                    let color = if alert.urgent {
                        ui.visuals().error_fg_color
                    } else {
                        ui.visuals().warn_fg_color
                    };
                    ui.colored_label(
                        color,
                        format!("{}: {}", alert.name, alert.message),
                    );
                }
                let Some((id, form)) = &mut self.selected else {
                    ui.label("Select a BitName");
                    return;
                };
                let name = loaded
                    .names
                    .iter()
                    .find(|name| name.details.info.row.id == *id);
                let Some(name) = name else {
                    ui.label("You no longer have this BitName");
                    return;
                };
                details::show(app, ui, &name.details);
                ui.separator();
                form.show(app, ui, name);
                if ui.button("Send").clicked() {
                    sent = self.outcome.set(form.send(app, *id));
                }
                self.outcome.show(ui);
            });
        });
        if sent {
            self.loaded.clear();
        }
    }
}
