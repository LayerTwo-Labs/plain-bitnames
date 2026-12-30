//! Shows everything that this node knows about a BitName

use eframe::egui;
use plain_bitnames::types::{
    BitNameSeqId,
    name::{NameState, Owner},
};
use plain_bitnames_app_rpc_api::names::BitNameDetails;

use crate::{
    app::App,
    gui::util::{UiExt, show_btc_amount},
};

pub fn title(details: &BitNameDetails) -> String {
    let id = details.info.row.id;
    match &details.info.plain_name {
        Some(name) => format!("{name} ({id})"),
        None => format!("{id} (name not known)"),
    }
}

fn state_color(ui: &egui::Ui, state: NameState) -> egui::Color32 {
    match state {
        NameState::PreviousName
        | NameState::PreRegistered
        | NameState::Compromised
        | NameState::Disputed => ui.visuals().error_fg_color,
        NameState::Recovering
        | NameState::RecentChange
        | NameState::Unlocking
        | NameState::IcannFormatted
        | NameState::Unlocked
        | NameState::New
        | NameState::Young => ui.visuals().warn_fg_color,
        NameState::Healthy
        | NameState::IcannSuperkey
        | NameState::Admin
        | NameState::Multisig => ui.visuals().text_color(),
    }
}

pub fn show_states(ui: &mut egui::Ui, details: &BitNameDetails) {
    ui.horizontal_wrapped(|ui| {
        for state in &details.info.states {
            ui.colored_label(state_color(ui, *state), state.to_string());
        }
    });
}

pub fn show(app: &App, ui: &mut egui::Ui, details: &BitNameDetails) {
    let BitNameDetails {
        info,
        onion,
        encryption_key,
        payload,
        second_payload,
        spending_sats,
        savings_sats,
        waiting_withdrawals,
    } = details;
    let label = |id: BitNameSeqId| app.label(id).to_string();
    let btc = |sats: u64| show_btc_amount(bitcoin::Amount::from_sat(sats));
    ui.heading(title(details));
    show_states(ui, details);
    let mut row = |name: &str, value: String| {
        ui.horizontal(|ui| {
            ui.add_sized((140., 18.), egui::Label::new(name));
            ui.add_sized((540., 18.), |ui: &mut egui::Ui| {
                ui.monospace_selectable_singleline(true, value)
            });
        });
    };
    match &info.row.owner {
        Some(Owner::Key(key)) => row("Owner key", key.to_string()),
        Some(Owner::Group { kind, members }) => {
            row("Owner", format!("{kind} group"));
            for member in members {
                row("Member", label(*member));
            }
        }
        None => row("Owner", "none".to_owned()),
    }
    if let Some(owned_by) = info.row.owned_by {
        row("Held by", label(owned_by));
    }
    if let Some(renamed_to) = info.row.renamed_to {
        row("Renamed to", label(renamed_to));
    }
    if let Some(vault) = info.row.vault {
        row("Vault", label(vault));
    }
    for friend in &info.row.friends {
        row(
            "Friend",
            format!("{}, {} units", label(friend.id), friend.units),
        );
    }
    if !info.row.friends.is_empty() {
        row("Units needed", info.row.status.units_needed.to_string());
    }
    row("Spending", btc(*spending_sats));
    row("Savings", btc(*savings_sats));
    for waiting in waiting_withdrawals {
        row(
            "Leaving savings",
            format!(
                "{}, ready at mainchain block {}",
                btc(waiting.value_sats),
                waiting.waiting.ready
            ),
        );
    }
    if let Some(onion) = onion {
        row(".onion address", onion.clone());
    }
    if let Some(key) = encryption_key {
        row("Encryption key", key.to_string());
    }
    if let Some(payload) = payload {
        let fields = [
            ("IPv4", payload.ipv4.map(|addr| addr.to_string())),
            ("IPv6", payload.ipv6.map(|addr| addr.to_string())),
            (
                "PayMail fee",
                payload.paymail_fee_sats.map(|fee| format!("{fee} sats")),
            ),
            ("Greeting", payload.greeting.clone()),
            ("Z-address", payload.z_address.clone()),
            ("Contacts", payload.contacts.clone()),
        ];
        for (name, value) in fields {
            if let Some(value) = value {
                row(name, value);
            }
        }
    } else if info.row.payload_hash != [0; 32] {
        row("Payload", "this node doesn't have it".to_owned());
    }
    if let Some(second_payload) = second_payload {
        row("Second payload", second_payload.clone());
    }
}
