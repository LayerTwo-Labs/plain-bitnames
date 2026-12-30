use eframe::egui;

use crate::app::App;

mod inbox;
mod send;

use inbox::Inbox;
use send::Send;

#[derive(Debug, Default, Eq, PartialEq)]
enum Tab {
    #[default]
    Inbox,
    Send,
}

#[derive(Default)]
pub struct Paymail {
    tab: Tab,
    inbox: Inbox,
    send: Send,
}

impl Paymail {
    pub fn show(
        &mut self,
        app: Option<&App>,
        ui: &mut egui::Ui,
    ) -> anyhow::Result<()> {
        ui.heading("My Paymail");
        egui::Panel::top("paymail_tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Inbox, "inbox");
                ui.selectable_value(&mut self.tab, Tab::Send, "send");
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Inbox => {
                self.inbox.show(app, ui);
            }
            Tab::Send => {
                self.send.show(app, ui);
            }
        });
        Ok(())
    }
}
