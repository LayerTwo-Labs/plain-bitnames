use eframe::egui;
use plain_bitnames_app_rpc_api::names::SendResult;

use super::forms::{ControlForm, Outcome, PayloadForm, parse_btc, text_field};
use crate::app::App;

#[derive(Debug, Default)]
struct Reserve {
    plain_name: String,
    fee: String,
    outcome: Outcome,
}

impl Reserve {
    fn send(&self, app: &App) -> anyhow::Result<SendResult> {
        let fee = parse_btc(&self.fee)?;
        let txid = app.reserve_name(self.plain_name.trim(), fee)?;
        Ok(SendResult::Sent { txid })
    }

    fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        ui.label(
            "Reserving hides which name you want. Once the reservation is in \
             a block, register the name. Endings such as .p2p, .bit and .ecash \
             all mean the same name, so you can leave them out.",
        );
        text_field(ui, "Name", "alice", &mut self.plain_name);
        text_field(ui, "Fee", "BTC", &mut self.fee);
        if ui
            .add_enabled(app.is_some(), egui::Button::new("Reserve"))
            .clicked()
            && let Some(app) = app
        {
            let res = self.send(app);
            if self.outcome.set(res) {
                self.plain_name.clear();
            }
        }
        self.outcome.show(ui);
    }
}

#[derive(Debug, Default)]
struct Register {
    plain_name: String,
    fee: String,
    control: ControlForm,
    payload: PayloadForm,
    outcome: Outcome,
}

impl Register {
    fn send(&self, app: &App) -> anyhow::Result<SendResult> {
        let res = app.register_name(
            self.plain_name.trim(),
            self.payload.parse()?,
            self.control.parse(app)?,
            parse_btc(&self.fee)?,
        )?;
        Ok(res)
    }

    fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        text_field(ui, "Name", "alice", &mut self.plain_name);
        ui.separator();
        self.control.show(ui);
        ui.separator();
        self.payload.show(ui);
        ui.separator();
        text_field(ui, "Fee", "BTC", &mut self.fee);
        if ui
            .add_enabled(app.is_some(), egui::Button::new("Register"))
            .clicked()
            && let Some(app) = app
        {
            let outcome = self.send(app);
            if self.outcome.set(outcome) {
                *self = Self {
                    outcome: std::mem::take(&mut self.outcome),
                    ..Self::default()
                };
            }
        }
        self.outcome.show(ui);
    }
}

#[derive(Default)]
pub(super) struct ReserveRegister {
    reserve: Reserve,
    register: Register,
}

impl ReserveRegister {
    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.push_id("reserve", |ui| {
                ui.heading("Reserve");
                self.reserve.show(app, ui);
            });
            ui.separator();
            ui.push_id("register", |ui| {
                ui.heading("Register");
                self.register.show(app, ui);
            });
        });
    }
}
