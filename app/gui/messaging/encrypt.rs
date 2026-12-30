use eframe::egui;

use plain_bitnames::types::{PublicKey, ecies};

use crate::{
    app::App,
    gui::util::{InnerResponseExt, UiExt},
};

#[derive(Debug)]
pub struct EncryptMessage {
    // Encryption pubkey or BitName
    receiver_input: String,
    // none if not yet set, otherwise result of parsing/resolving receiver pubkey
    receiver_pubkey: Option<anyhow::Result<PublicKey>>,
    plaintext: String,
    // none if not yet computed, otherwise result of attempting to encrypt
    ciphertext: Option<anyhow::Result<String>>,
}

impl EncryptMessage {
    pub fn new() -> Self {
        Self {
            receiver_input: String::new(),
            receiver_pubkey: None,
            plaintext: String::new(),
            ciphertext: None,
        }
    }

    fn show_error(ui: &mut egui::Ui, error: &anyhow::Error) {
        ui.monospace_selectable_singleline(false, "Error: ");
        ui.horizontal_wrapped(|ui| {
            ui.monospace_selectable_multiline(format!("{error:#}"));
        });
    }

    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        let Some(app) = app else {
            return;
        };
        ui.monospace("Receiver's BitName or Encryption Pubkey (Bech32m):");
        let receiver_input_response =
            ui.add(egui::TextEdit::singleline(&mut self.receiver_input));
        if receiver_input_response.changed() {
            let receiver_pubkey =
                super::resolve_pubkey(app, &self.receiver_input);
            self.receiver_pubkey = Some(receiver_pubkey);
        }
        let plaintext_response = egui::Panel::left("plaintext message")
            .exact_size(ui.available_width() / 2.)
            .resizable(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.monospace("Plaintext message:");
                    ui.add(egui::TextEdit::multiline(&mut self.plaintext))
                })
                .join()
            })
            .join();
        let receiver_pubkey = match &self.receiver_pubkey {
            None => {
                return;
            }
            Some(Err(err)) => {
                self.ciphertext = None;
                Self::show_error(ui, err);
                return;
            }
            Some(Ok(receiver_pubkey)) => receiver_pubkey,
        };
        // regenerate ciphertext if possible
        if receiver_input_response.changed() || plaintext_response.changed() {
            let rng = rand::rng();
            self.ciphertext = Some(
                // MUST instantiate a new ecies instance, even if only the
                // plaintext has changed. This is to prevent re-use of
                // ephemeral public keys & shared secrets.
                ecies::encrypt(rng, receiver_pubkey, self.plaintext.as_bytes())
                    .map(const_hex::encode)
                    .map_err(|err| anyhow::anyhow!("{err:?}")),
            );
        }
        let ciphertext = match &self.ciphertext {
            None => {
                return;
            }
            Some(Err(err)) => {
                Self::show_error(ui, err);
                return;
            }
            Some(Ok(ciphertext)) => ciphertext,
        };
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.monospace("Encrypted message:");
                ui.monospace_selectable_multiline(ciphertext.as_str());
                if ui.button("📋").on_hover_text("Click to copy").clicked() {
                    ui.output_mut(|po| {
                        po.commands.push(egui::OutputCommand::CopyText(
                            ciphertext.clone(),
                        ))
                    })
                }
            })
        });
    }
}
