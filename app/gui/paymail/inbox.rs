use eframe::egui;
use plain_bitnames::types::OutPoint;
use plain_bitnames_app_rpc_api::names::PaymailMessage;

use crate::{
    app::App,
    gui::{
        bitnames::Cached,
        util::{UiExt, show_btc_amount},
    },
};

#[derive(Default)]
pub struct Inbox {
    messages: Cached<Vec<PaymailMessage>>,
    selected: Option<OutPoint>,
}

impl Inbox {
    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        let Some(app) = app else {
            return;
        };
        let messages = match self.messages.get(|| app.get_paymail()) {
            Ok(messages) => messages,
            Err(err) => {
                ui.monospace_selectable_multiline(err);
                return;
            }
        };
        egui::Panel::left("Inbox").show(ui, |ui| {
            if messages.is_empty() {
                ui.label("No messages yet");
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for message in messages {
                    let height = match message.height {
                        Some(height) => format!("block {height}"),
                        None => "deposit".to_owned(),
                    };
                    let text = format!("To {}, {height}", message.to);
                    ui.selectable_value(
                        &mut self.selected,
                        Some(message.outpoint),
                        text,
                    );
                }
            });
        });
        let selected = messages
            .iter()
            .find(|message| Some(message.outpoint) == self.selected);
        if let Some(message) = selected {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading(format!("To {}", message.to));
                let value = bitcoin::Amount::from_sat(message.value_sats);
                ui.label(format!("With {}", show_btc_amount(value)));
                ui.separator();
                match &message.message {
                    Some(text) => {
                        ui.monospace_selectable_multiline(text.as_str());
                    }
                    None => {
                        ui.label("This wallet can't decrypt the message:");
                        ui.monospace_selectable_multiline(
                            message.memo.as_str(),
                        );
                    }
                }
            });
        }
    }
}
