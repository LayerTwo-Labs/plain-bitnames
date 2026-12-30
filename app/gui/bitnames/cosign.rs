use eframe::egui;
use plain_bitnames::types::transaction::PartialTransaction;
use plain_bitnames_app_rpc_api::names::TransactionReview;

use super::forms::Outcome;
use crate::{
    app::App,
    gui::util::{UiExt, show_btc_amount, show_owner},
};

/// Shows what a transaction of someone else does, and signs it
#[derive(Default)]
pub(super) struct Cosign {
    text: String,
    review: Option<Result<(PartialTransaction, TransactionReview), String>>,
    outcome: Outcome,
}

impl Cosign {
    fn review(
        app: &App,
        text: &str,
    ) -> anyhow::Result<(PartialTransaction, TransactionReview)> {
        let transaction: PartialTransaction = serde_json::from_str(text)?;
        let review = app.review(&transaction)?;
        Ok((transaction, review))
    }

    fn show_review(
        app: &App,
        ui: &mut egui::Ui,
        partial: &PartialTransaction,
        review: &TransactionReview,
    ) {
        let change = bitcoin::SignedAmount::from_sat(review.wallet_change_sats);
        ui.strong(format!("Your balance changes by {change}"));
        let fee = bitcoin::Amount::from_sat(review.fee_sats);
        ui.label(format!("Fee: {}", show_btc_amount(fee)));
        if let Some(op) = partial.transaction.name_op() {
            let name = op
                .id()
                .map(|id| app.label(id).to_string())
                .unwrap_or_default();
            ui.strong(format!("It acts on BitName {name}:"));
            match serde_json::to_string_pretty(op) {
                Ok(op) => {
                    ui.monospace_selectable_multiline(op);
                }
                Err(err) => {
                    ui.label(err.to_string());
                }
            }
        }
        ui.label("Outputs:");
        for output in &partial.transaction.outputs {
            use plain_bitnames::types::GetValue as _;
            ui.monospace(format!(
                "{} to {}",
                show_btc_amount(output.get_value()),
                show_owner(&output.owner)
            ));
        }
        for (label, names) in [
            ("You would sign as:", &review.would_sign),
            ("Others that still have to sign:", &review.missing),
        ] {
            if !names.is_empty() {
                ui.label(label);
                for name in names {
                    ui.monospace(name.to_string());
                }
            }
        }
    }

    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        ui.heading("Co-sign a transaction");
        ui.label(
            "Paste a transaction that someone sent you, such as an offer to \
             buy your BitName, or a payment by a group that you are in.",
        );
        let Some(app) = app else {
            return;
        };
        let text = egui::ScrollArea::vertical()
            .id_salt("pasted_transaction")
            .max_height(150.)
            .show(ui, |ui| ui.text_edit_multiline(&mut self.text))
            .inner;
        if text.changed() {
            self.outcome.clear();
            self.review = (!self.text.trim().is_empty()).then(|| {
                Self::review(app, &self.text).map_err(|err| format!("{err:#}"))
            });
        }
        let mut sign = false;
        match &self.review {
            None => (),
            Some(Err(err)) => {
                ui.colored_label(ui.visuals().error_fg_color, err);
            }
            Some(Ok((partial, review))) => {
                Self::show_review(app, ui, partial, review);
                sign = ui.button("Sign, and send if complete").clicked();
            }
        }
        if sign && let Some(Ok((partial, _))) = self.review.take() {
            let res = app.sign_partial(partial, true);
            if self.outcome.set(res.map_err(anyhow::Error::from)) {
                self.text.clear();
            }
        }
        self.outcome.show(ui);
    }
}
