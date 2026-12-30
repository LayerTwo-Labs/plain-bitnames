use eframe::egui;
use plain_bitnames::types::name::NameRef;
use plain_bitnames_app_rpc_api::names::SendResult;

use crate::{
    app::App,
    gui::bitnames::{Outcome, parse_btc, text_field},
};

#[derive(Default)]
pub struct Send {
    to: String,
    message: String,
    value: String,
    fee: String,
    outcome: Outcome,
}

impl Send {
    fn send(&self, app: &App) -> anyhow::Result<SendResult> {
        let to: NameRef = self.to.trim().parse()?;
        let value = if self.value.trim().is_empty() {
            None
        } else {
            Some(parse_btc(&self.value)?)
        };
        let txid = app.send_paymail(
            app.get_name(&to)?,
            &self.message,
            value,
            parse_btc(&self.fee)?,
        )?;
        Ok(SendResult::Sent { txid })
    }

    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        text_field(ui, "To", "alice", &mut self.to);
        ui.add(
            egui::TextEdit::multiline(&mut self.message)
                .hint_text("Message, which only the receiver can read")
                .desired_width(450.),
        );
        text_field(
            ui,
            "Amount",
            "BTC, empty for the receiver's minimum",
            &mut self.value,
        );
        text_field(ui, "Fee", "BTC", &mut self.fee);
        if ui
            .add_enabled(app.is_some(), egui::Button::new("Send"))
            .clicked()
            && let Some(app) = app
        {
            let res = self.send(app);
            if self.outcome.set(res) {
                self.message.clear();
            }
        }
        self.outcome.show(ui);
    }
}
