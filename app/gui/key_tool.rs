//! Turn typed text into seed words and the first keys of a wallet

use std::collections::HashSet;

use eframe::egui::{self, RichText};
use plain_bitnames::wallet::{TextSeed, WordCount};

/// A random character that someone types has about 2 bits of randomness, or
/// more, and seed words should have at least 128
const MIN_CHARS: usize = 64;
const MIN_DIFFERENT_CHARS: usize = 12;

fn looks_guessable(text: &str) -> bool {
    text.chars().count() < MIN_CHARS
        || text.chars().collect::<HashSet<_>>().len() < MIN_DIFFERENT_CHARS
}

// Doesn't implement `Debug`, so that the text can't end up in a log
#[derive(Default)]
pub struct KeyTool {
    is_open: bool,
    text: String,
    words: WordCount,
    res: Option<Result<TextSeed, String>>,
}

impl KeyTool {
    fn update(&mut self) {
        self.res = (!self.text.is_empty()).then(|| {
            TextSeed::new(&self.text, self.words)
                .map_err(|err| format!("{:#}", anyhow::Error::from(err)))
        });
    }

    fn show_value(ui: &mut egui::Ui, label: &str, note: &str, value: &str) {
        ui.add_space(8.);
        ui.horizontal(|ui| {
            ui.strong(label);
            ui.weak(note);
            if ui.button("Copy").clicked() {
                ui.copy_text(value.to_owned());
            }
        });
        ui.add(egui::Label::new(RichText::new(value).monospace()).wrap());
    }

    fn show_input(&mut self, ui: &mut egui::Ui) {
        let mut changed = ui
            .add(
                egui::TextEdit::multiline(&mut self.text)
                    .hint_text("Type a long series of random keys")
                    .font(egui::TextStyle::Monospace)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            )
            .changed();
        ui.horizontal(|ui| {
            let add_random = ui
                .button("Add randomness from this computer")
                .on_hover_text("Adds 64 random characters to the end");
            if add_random.clicked() {
                let random: [u8; 32] = rand::random();
                self.text.push_str(&const_hex::encode(random));
                changed = true;
            }
            if ui.button("Clear").clicked() {
                *self = Self {
                    is_open: true,
                    words: self.words,
                    ..Self::default()
                };
            }
            ui.separator();
            for (words, label) in [
                (WordCount::TwentyFour, "24 words"),
                (WordCount::Twelve, "12 words"),
            ] {
                changed |=
                    ui.radio_value(&mut self.words, words, label).changed();
            }
            ui.separator();
            ui.weak(format!("{} characters", self.text.chars().count()));
        });
        if changed {
            self.update();
        }
    }

    fn viewport_id() -> egui::ViewportId {
        egui::ViewportId::from_hash_of("key_tool")
    }

    pub fn show_menu(&mut self, ui: &mut egui::Ui) {
        ui.menu_button("Tools", |ui| {
            if ui.button("Key Tool").clicked() {
                self.is_open = true;
                // It may be open already, behind another window
                ui.ctx().send_viewport_cmd_to(
                    Self::viewport_id(),
                    egui::ViewportCommand::Focus,
                );
            }
        });
    }

    /// Show the window, if it is open. Closing it forgets the text.
    pub fn show_window(&mut self, ctx: &egui::Context) {
        if !self.is_open {
            return;
        }
        let builder = super::viewport()
            .with_title("BitNames Key Tool")
            .with_inner_size((800., 480.));
        let close = ctx.show_viewport_immediate(
            Self::viewport_id(),
            builder,
            |ui, _class| {
                egui::CentralPanel::default().show(ui, |ui| self.show(ui));
                ui.input(|input| input.viewport().close_requested())
            },
        );
        if close {
            *self = Self::default();
        }
    }

    fn show(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(
                "Turn random typing into seed words, and the first public key \
                 and address of a BitNames wallet with those words. The same \
                 text always gives the same result.",
            );
            ui.label(
                RichText::new(
                    "Anyone who can guess the text can take everything that \
                     the words protect. Don't use a phrase, a quote or a \
                     password.",
                )
                .color(ui.visuals().warn_fg_color),
            );
            ui.label(
                "Nothing here is saved, and this wallet isn't changed. Write \
                 the words down before you close this window.",
            );
            ui.add_space(8.);
            self.show_input(ui);
            match &self.res {
                None => (),
                Some(Err(err)) => {
                    ui.colored_label(ui.visuals().error_fg_color, err);
                }
                Some(Ok(res)) => {
                    if looks_guessable(&self.text) {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            format!(
                                "This text is too easy to guess. Type at \
                                 least {MIN_CHARS} random characters.",
                            ),
                        );
                    }
                    Self::show_value(
                        ui,
                        "Hash",
                        "SHA-256 of the text. Keep it secret, like the words",
                        &const_hex::encode(res.hash),
                    );
                    Self::show_value(
                        ui,
                        "Seed words",
                        "BIP39. Never share them",
                        &res.mnemonic,
                    );
                    Self::show_value(
                        ui,
                        "Public key",
                        "Can own a BitName. Safe to share",
                        &res.public_key.to_string(),
                    );
                    Self::show_value(
                        ui,
                        "Address",
                        "Can receive coins. Safe to share",
                        &res.address.to_string(),
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn guessable_text() {
        let random =
            "q8w!hf0s;ldkfj2093rjfm,xcvn bq23r9-0ipsdofj;lk23nr.,sdf09u12p3ok";
        assert_eq!(random.len(), MIN_CHARS);
        assert!(!looks_guessable(random));
        assert!(looks_guessable(&random[1..]));
        assert!(looks_guessable(&"ab".repeat(100)));
    }
}
