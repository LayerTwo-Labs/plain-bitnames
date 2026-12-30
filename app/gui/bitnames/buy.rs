use eframe::egui;
use plain_bitnames::types::name::{Destination, NameRef};
use plain_bitnames_app_rpc_api::names::SendResult;

use super::forms::{ControlForm, Outcome, parse_btc, text_field};
use crate::app::App;

/// Creates a transaction that buys a BitName, for the seller to complete
#[derive(Debug, Default)]
pub(super) struct Buy {
    name: String,
    price: String,
    pay_to: String,
    fee: String,
    control: ControlForm,
    outcome: Outcome,
}

impl Buy {
    fn send(&self, app: &App) -> anyhow::Result<SendResult> {
        let name: NameRef = self.name.trim().parse()?;
        let pay_to: Destination = self.pay_to.trim().parse()?;
        let res = app.buy_name(
            app.get_name(&name)?,
            parse_btc(&self.price)?,
            app.resolve_destination(&pay_to)?.owner,
            self.control.parse(app)?,
            parse_btc(&self.fee)?,
        )?;
        Ok(res)
    }

    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        ui.heading("Buy a BitName");
        ui.label(
            "The name must be Unlocked. Agree on a price with the seller, and \
             send them the transaction that this makes. The payment and the \
             name change hands together, once the seller signs too.",
        );
        text_field(ui, "Name", "alice", &mut self.name);
        text_field(ui, "Price", "BTC", &mut self.price);
        text_field(
            ui,
            "Pay to",
            "address or another BitName of the seller",
            &mut self.pay_to,
        );
        ui.separator();
        ui.label("After the sale:");
        self.control.show(ui);
        ui.separator();
        text_field(ui, "Fee", "BTC", &mut self.fee);
        if ui
            .add_enabled(app.is_some(), egui::Button::new("Make offer"))
            .clicked()
            && let Some(app) = app
        {
            let res = self.send(app);
            self.outcome.set(res);
        }
        self.outcome.show(ui);
    }
}
