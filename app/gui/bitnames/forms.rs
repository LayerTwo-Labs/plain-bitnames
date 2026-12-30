//! Input fields that several screens share

use std::time::{Duration, Instant};

use eframe::egui;
use plain_bitnames::types::name::{
    Friend, FriendRef, NameRef, Owner, PayloadFields, UnitsNeeded,
};
use plain_bitnames_app_rpc_api::names::{Control, SendResult};

use crate::{app::App, gui::util::UiExt};

/// A value that is read from the node again after a while, instead of in each
/// frame
#[derive(Debug)]
pub struct Cached<T> {
    value: Option<(Instant, Result<T, String>)>,
}

impl<T> Default for Cached<T> {
    fn default() -> Self {
        Self { value: None }
    }
}

impl<T> Cached<T> {
    const MAX_AGE: Duration = Duration::from_secs(2);

    pub fn clear(&mut self) {
        self.value = None;
    }

    pub fn get<E>(
        &mut self,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<&T, &str>
    where
        anyhow::Error: From<E>,
    {
        let is_fresh = self
            .value
            .as_ref()
            .is_some_and(|(read_at, _)| read_at.elapsed() < Self::MAX_AGE);
        if !is_fresh {
            self.value = None;
        }
        let (_, value) = self.value.get_or_insert_with(|| {
            let value =
                read().map_err(|err| format!("{:#}", anyhow::Error::from(err)));
            (Instant::now(), value)
        });
        value.as_ref().map_err(String::as_str)
    }
}

/// What happened after the last click
#[derive(Debug, Default)]
pub struct Outcome(Option<Result<SendResult, String>>);

impl Outcome {
    /// Returns whether it succeeded
    pub fn set(&mut self, res: anyhow::Result<SendResult>) -> bool {
        let res = res.map_err(|err| {
            tracing::error!("{err:#}");
            format!("{err:#}")
        });
        let is_ok = res.is_ok();
        self.0 = Some(res);
        is_ok
    }

    pub fn clear(&mut self) {
        self.0 = None;
    }

    pub fn show(&self, ui: &mut egui::Ui) {
        match &self.0 {
            None => (),
            Some(Err(err)) => {
                ui.colored_label(ui.visuals().error_fg_color, err);
            }
            Some(Ok(SendResult::Sent { txid })) => {
                ui.label(format!("Sent, in transaction {txid}"));
            }
            Some(Ok(SendResult::Signed { transaction })) => {
                ui.label("Signed, but not sent");
                copy_json(ui, transaction);
            }
            Some(Ok(SendResult::NeedsSignatures {
                missing,
                missing_addresses,
                transaction,
            })) => {
                ui.label("Not sent yet. These still have to sign it:");
                for name in missing {
                    ui.monospace(name.to_string());
                }
                for address in missing_addresses {
                    ui.monospace(address.to_string());
                }
                ui.label(
                    "Send them this text. They can sign it in the `Co-sign` \
                     tab.",
                );
                copy_json(ui, transaction);
            }
        }
    }
}

fn copy_json<T: serde::Serialize>(ui: &mut egui::Ui, value: &T) {
    let json = match serde_json::to_string(value) {
        Ok(json) => json,
        Err(err) => {
            ui.label(format!("{err:#}"));
            return;
        }
    };
    if ui.button("Copy transaction").clicked() {
        ui.output_mut(|output| {
            output
                .commands
                .push(egui::OutputCommand::CopyText(json.clone()))
        });
    }
    egui::ScrollArea::vertical()
        .id_salt("transaction_json")
        .max_height(100.)
        .show(ui, |ui| ui.monospace_selectable_multiline(json));
}

/// A labelled text field
pub fn text_field(
    ui: &mut egui::Ui,
    label: &str,
    hint: &str,
    value: &mut String,
) -> egui::Response {
    ui.horizontal(|ui| {
        ui.add_sized((140., 18.), egui::Label::new(label));
        ui.add(
            egui::TextEdit::singleline(value)
                .hint_text(hint)
                .desired_width(300.),
        )
    })
    .inner
}

pub fn parse_btc(text: &str) -> anyhow::Result<bitcoin::Amount> {
    let text = text.trim();
    anyhow::ensure!(!text.is_empty(), "enter an amount and a fee in BTC");
    bitcoin::Amount::from_str_in(text, bitcoin::Denomination::Bitcoin)
        .map_err(|err| anyhow::anyhow!("invalid amount `{text}`: {err}"))
}

fn non_empty(text: &str) -> Option<&str> {
    let text = text.trim();
    (!text.is_empty()).then_some(text)
}

fn parse_opt<T>(field: &str, text: &str) -> anyhow::Result<Option<T>>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    non_empty(text)
        .map(str::parse)
        .transpose()
        .map_err(|err| anyhow::anyhow!("invalid {field}: {err}"))
}

/// An owner key or group. `None` if the text is empty.
pub fn parse_owner(app: &App, text: &str) -> anyhow::Result<Option<Owner>> {
    match parse_opt("owner", text)? {
        Some(owner) => Ok(Some(app.resolve_owner(&owner)?)),
        None => Ok(None),
    }
}

pub fn parse_name(
    app: &App,
    text: &str,
) -> anyhow::Result<Option<plain_bitnames::types::BitNameSeqId>> {
    match parse_opt::<NameRef>("BitName", text)? {
        Some(name) => Ok(Some(app.get_name(&name)?)),
        None => Ok(None),
    }
}

/// Friends such as `alice=50, bob=100`
pub fn parse_friends(app: &App, text: &str) -> anyhow::Result<Vec<Friend>> {
    text.split(',')
        .filter_map(non_empty)
        .map(|friend| {
            let friend: FriendRef = friend.parse().map_err(|err| {
                anyhow::anyhow!("invalid friend `{friend}`: {err}")
            })?;
            Ok(app.resolve_friend(&friend)?)
        })
        .collect()
}

pub const OWNER_HINT: &str = "key, or 2-of-3:alice,bob,carol";
pub const FRIENDS_HINT: &str = "alice=50, bob=50, carol=100";

pub fn units_dropdown(ui: &mut egui::Ui, units: &mut UnitsNeeded) {
    ui.horizontal(|ui| {
        ui.add_sized((140., 18.), egui::Label::new("Units needed"));
        egui::ComboBox::from_id_salt("units_needed")
            .selected_text(units.to_string())
            .show_ui(ui, |ui| {
                for option in UnitsNeeded::ALL {
                    ui.selectable_value(units, option, option.to_string());
                }
            });
    });
}

/// Who will control a BitName that is registered or bought
#[derive(Debug, Default)]
pub struct ControlForm {
    owner: String,
    vault: String,
    friends: String,
    units_needed: UnitsNeeded,
}

impl ControlForm {
    pub fn show(&mut self, ui: &mut egui::Ui) {
        text_field(ui, "Owner", "empty for a new key", &mut self.owner)
            .on_hover_text(OWNER_HINT);
        text_field(ui, "Vault", "optional BitName", &mut self.vault);
        text_field(ui, "Friends", FRIENDS_HINT, &mut self.friends)
            .on_hover_text(
                "Friends can recover the name together, if their units add up \
                 to the number below",
            );
        units_dropdown(ui, &mut self.units_needed);
    }

    pub fn parse(&self, app: &App) -> anyhow::Result<Control> {
        Ok(Control {
            owner: parse_owner(app, &self.owner)?,
            vault: parse_name(app, &self.vault)?,
            friends: parse_friends(app, &self.friends)?,
            units_needed: self.units_needed,
        })
    }
}

#[derive(Debug, Default)]
pub struct PayloadForm {
    /// Fields that have no input
    other: PayloadFields,
    ipv4: String,
    ipv6: String,
    paymail_fee_sats: String,
    encryption_key: String,
    greeting: String,
    z_address: String,
    contacts: String,
    onion: String,
}

fn show_opt<T: ToString>(value: &Option<T>) -> String {
    value.as_ref().map(T::to_string).unwrap_or_default()
}

impl From<&PayloadFields> for PayloadForm {
    fn from(fields: &PayloadFields) -> Self {
        Self {
            other: fields.clone(),
            ipv4: show_opt(&fields.ipv4),
            ipv6: show_opt(&fields.ipv6),
            paymail_fee_sats: show_opt(&fields.paymail_fee_sats),
            encryption_key: show_opt(&fields.encryption_key),
            greeting: show_opt(&fields.greeting),
            z_address: show_opt(&fields.z_address),
            contacts: show_opt(&fields.contacts),
            onion: show_opt(&fields.onion),
        }
    }
}

impl PayloadForm {
    pub fn show(&mut self, ui: &mut egui::Ui) {
        text_field(ui, "IPv4", "1.2.3.4:80", &mut self.ipv4);
        text_field(ui, "IPv6", "[::1]:80", &mut self.ipv6);
        text_field(ui, "PayMail fee", "sats", &mut self.paymail_fee_sats)
            .on_hover_text("Messages that pay less aren't shown");
        text_field(
            ui,
            "Encryption key",
            "empty for the owner key",
            &mut self.encryption_key,
        );
        text_field(ui, "Greeting", "", &mut self.greeting);
        text_field(ui, "Z-address", "", &mut self.z_address);
        text_field(ui, "Contacts", "", &mut self.contacts);
        text_field(
            ui,
            ".onion address",
            "only for a name of a group",
            &mut self.onion,
        );
    }

    pub fn parse(&self) -> anyhow::Result<PayloadFields> {
        let text = |text: &str| non_empty(text).map(str::to_owned);
        Ok(PayloadFields {
            ipv4: parse_opt("IPv4 address", &self.ipv4)?,
            ipv6: parse_opt("IPv6 address", &self.ipv6)?,
            paymail_fee_sats: parse_opt("PayMail fee", &self.paymail_fee_sats)?,
            encryption_key: parse_opt("encryption key", &self.encryption_key)?,
            greeting: text(&self.greeting),
            z_address: text(&self.z_address),
            contacts: text(&self.contacts),
            onion: text(&self.onion),
            ..self.other.clone()
        })
    }
}
