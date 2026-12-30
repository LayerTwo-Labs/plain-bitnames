use eframe::egui;
use strum::{EnumIter, IntoEnumIterator};

use crate::app::App;

mod all_bitnames;
mod buy;
mod cosign;
mod details;
mod forms;
mod my_bitnames;
mod reserve_register;

use all_bitnames::AllBitNames;
use buy::Buy;
use cosign::Cosign;
pub(super) use forms::{Cached, Outcome, parse_btc, text_field};
use my_bitnames::MyBitNames;
use reserve_register::ReserveRegister;

#[derive(Default, EnumIter, Eq, PartialEq, strum::Display)]
enum Tab {
    #[default]
    #[strum(to_string = "My BitNames")]
    MyBitNames,
    #[strum(to_string = "Reserve & Register")]
    ReserveRegister,
    #[strum(to_string = "Buy")]
    Buy,
    #[strum(to_string = "Co-sign")]
    Cosign,
    #[strum(to_string = "All BitNames")]
    AllBitNames,
}

#[derive(Default)]
pub struct BitNames {
    all_bitnames: AllBitNames,
    buy: Buy,
    cosign: Cosign,
    my_bitnames: MyBitNames,
    reserve_register: ReserveRegister,
    tab: Tab,
}

impl BitNames {
    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        egui::Panel::top("bitnames_tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                Tab::iter().for_each(|tab_variant| {
                    let tab_name = tab_variant.to_string();
                    ui.selectable_value(&mut self.tab, tab_variant, tab_name);
                })
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::MyBitNames => self.my_bitnames.show(app, ui),
            Tab::ReserveRegister => self.reserve_register.show(app, ui),
            Tab::Buy => self.buy.show(app, ui),
            Tab::Cosign => self.cosign.show(app, ui),
            Tab::AllBitNames => self.all_bitnames.show(app, ui),
        });
    }
}
