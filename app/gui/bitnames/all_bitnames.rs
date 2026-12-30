use eframe::egui;
use plain_bitnames::types::{BitNameSeqId, name::NameRef};
use plain_bitnames_app_rpc_api::names::BitNameDetails;

use super::{details, forms::Cached};
use crate::{app::App, gui::util::UiExt};

const PAGE_SIZE: u32 = 50;

#[derive(Debug, Default)]
pub(super) struct AllBitNames {
    query: String,
    /// First ID of this page, and of the pages before it
    pages: Vec<BitNameSeqId>,
    names: Cached<Vec<BitNameDetails>>,
}

impl AllBitNames {
    fn read(
        app: &App,
        query: &str,
        start: Option<BitNameSeqId>,
    ) -> anyhow::Result<Vec<BitNameDetails>> {
        let query = query.trim();
        if query.is_empty() {
            // One more shows if there is another page
            return Ok(app.list_names(start, Some(PAGE_SIZE + 1))?);
        }
        let name: NameRef = query.parse()?;
        match app.resolve_name(&name)? {
            Some(id) => Ok(vec![app.detail(id)?]),
            None => Ok(Vec::new()),
        }
    }

    pub fn show(&mut self, app: Option<&App>, ui: &mut egui::Ui) {
        let Some(app) = app else {
            return;
        };
        let query = ui.add(
            egui::TextEdit::singleline(&mut self.query)
                .hint_text("Name, or ID such as 1739-0129")
                .desired_width(250.),
        );
        if query.changed() {
            self.names.clear();
        }
        let start = self.pages.last().copied();
        let names = match self.names.get(|| Self::read(app, &self.query, start))
        {
            Ok(names) => names,
            Err(err) => {
                ui.monospace_selectable_multiline(err);
                return;
            }
        };
        let next = names
            .get(PAGE_SIZE as usize)
            .map(|details| details.info.row.id);
        let mut new_page = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.pages.is_empty(), egui::Button::new("<"))
                .clicked()
            {
                self.pages.pop();
                new_page = true;
            }
            if ui
                .add_enabled(next.is_some(), egui::Button::new(">"))
                .clicked()
            {
                self.pages.extend(next);
                new_page = true;
            }
        });
        if names.is_empty() {
            ui.label("Nothing found");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for details in names.iter().take(PAGE_SIZE as usize) {
                egui::CollapsingHeader::new(details::title(details))
                    .id_salt(details.info.row.id.to_u32())
                    .default_open(names.len() == 1)
                    .show(ui, |ui| details::show(app, ui, details));
            }
        });
        if new_page {
            self.names.clear();
        }
    }
}
