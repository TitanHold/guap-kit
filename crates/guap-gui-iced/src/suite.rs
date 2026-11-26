use std::sync::Arc;

use guap_table::TableProvider;

use crate::grid::{DataGridMessage, IcedDataGrid};

#[derive(Debug, Clone)]
pub struct IcedSuiteConfig {
    pub app_title: String,
    pub dark_mode: bool,
    pub window_size: (f32, f32),
}

impl Default for IcedSuiteConfig {
    fn default() -> Self {
        Self {
            app_title: "GUAP Console (Iced)".to_string(),
            dark_mode: true,
            window_size: (1360.0, 820.0),
        }
    }
}

pub fn run_iced_suite(config: IcedSuiteConfig, providers: Vec<Arc<dyn TableProvider>>) -> iced::Result {
    let title = config.app_title.clone();
    let dark_mode = config.dark_mode;
    let (width, height) = config.window_size;

    iced::application(
        move || {
            let grid = IcedDataGrid::new(providers.clone()).with_dark_mode(dark_mode);
            (grid, iced::Task::<DataGridMessage>::none())
        },
        IcedDataGrid::update,
        IcedDataGrid::view,
    )
    .title(move |_: &IcedDataGrid| title.clone())
    .theme(IcedDataGrid::theme)
    .window(iced::window::Settings {
        size: iced::Size::new(width, height),
        min_size: Some(iced::Size::new(880.0, 520.0)),
        position: iced::window::Position::Centered,
        ..Default::default()
    })
    .run()
}
