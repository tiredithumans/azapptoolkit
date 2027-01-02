//! Shared visual primitives used across views. Each component is small
//! (a few lines of Leptos + a class on a styled root). The CSS lives in
//! `styles.css` under the "UI primitives" section.

mod badge;
mod button;
mod callout;
mod card;
mod copy_block;
mod copy_icon_button;
mod copyable_id;
mod data_age;
mod data_table;
mod date_input;
mod detail_load_error;
mod empty_state;
mod field;
mod form_error;
mod icon_button;
mod input;
mod progress_bar;
mod read_id;
mod row_open_button;
mod search_input;
mod section_header;
mod select;
mod show_more;
mod skeleton;
mod spinner;
mod tab_bar;
mod textarea;

pub use badge::{Badge, BadgeTone};
pub use button::{Button, ButtonAppearance};
pub use callout::Callout;
pub use card::Card;
pub use copy_block::CopyBlock;
pub use copy_icon_button::CopyIconButton;
pub use copyable_id::CopyableId;
pub use data_age::{DataAge, stamp_data_age};
pub use data_table::DataTable;
pub use date_input::DateInput;
pub use detail_load_error::DetailLoadError;
pub use empty_state::EmptyState;
pub use field::Field;
pub use form_error::FormError;
pub use icon_button::IconButton;
pub use input::Input;
pub use progress_bar::ProgressBar;
pub use read_id::ReadId;
pub use row_open_button::RowOpenButton;
pub use search_input::SearchInput;
pub use section_header::SectionHeader;
pub use select::Select;
pub use show_more::ShowMore;
pub use skeleton::{DetailSkeleton, Skeleton, SkeletonCard, SkeletonList};
pub use spinner::Spinner;
pub use tab_bar::{TabBar, TabBarItem, tab_id};
pub use textarea::Textarea;
