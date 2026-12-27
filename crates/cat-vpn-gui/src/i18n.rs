use fluent_bundle::{concurrent::FluentBundle, FluentArgs, FluentResource};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

pub static LANGUAGES: [Language; 2] = [
    Language::new("en", "English", include_str!("../locales/en.ftl")),
    Language::new("vi", "Tiếng Việt", include_str!("../locales/vi.ftl")),
];

pub struct Language {
    pub code: &'static str,
    pub name: &'static str,
    source: &'static str,
    bundle: OnceLock<FluentBundle<FluentResource>>,
}

impl Language {
    const fn new(code: &'static str, name: &'static str, source: &'static str) -> Self {
        Self {
            code,
            name,
            source,
            bundle: OnceLock::new(),
        }
    }

    fn bundle(&self) -> &FluentBundle<FluentResource> {
        self.bundle.get_or_init(|| {
            let resource =
                FluentResource::try_new(self.source.to_owned()).expect("invalid Fluent catalog");
            let mut bundle =
                FluentBundle::new_concurrent(vec![self.code.parse().expect("invalid locale")]);
            // The shipped languages are left-to-right, as are their technical values.
            bundle.set_use_isolating(false);
            bundle
                .add_resource(resource)
                .expect("duplicate Fluent messages");
            bundle
        })
    }
}

struct LocaleState(AtomicUsize);

impl LocaleState {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn index_for(locale: Option<&str>) -> usize {
        LANGUAGES
            .iter()
            .position(|language| Some(language.code) == locale)
            .unwrap_or(0)
    }

    fn set(&self, locale: Option<&str>) -> bool {
        let next = Self::index_for(locale);
        self.0.swap(next, Ordering::Relaxed) != next
    }

    fn current(&self) -> &'static Language {
        let idx = self.0.load(Ordering::Relaxed);
        LANGUAGES.get(idx).unwrap_or(&LANGUAGES[0])
    }

    fn translate(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        format_message(self.current().bundle(), id, args)
    }
}

static ACTIVE: LocaleState = LocaleState::new();

pub fn init(locale: Option<&str>) {
    let _ = set_language(locale);
}

pub fn set_language(locale: Option<&str>) -> bool {
    ACTIVE.set(locale)
}

pub fn current_language_code() -> &'static str {
    ACTIVE.current().code
}

pub fn tr(id: &str) -> String {
    translate(id, None)
}

pub fn translate(id: &str, args: Option<&FluentArgs<'_>>) -> String {
    ACTIVE.translate(id, args)
}

fn format_message(
    active: &FluentBundle<FluentResource>,
    id: &str,
    args: Option<&FluentArgs<'_>>,
) -> String {
    for bundle in [active, LANGUAGES[0].bundle()] {
        if let Some(pattern) = bundle.get_message(id).and_then(|message| message.value()) {
            let mut errors = Vec::new();
            let text = bundle.format_pattern(pattern, args, &mut errors);
            if errors.is_empty() {
                return text.into_owned();
            }
        }
    }
    tracing::warn!("Missing or invalid translation: {id}");
    id.to_owned()
}

macro_rules! trf {
    ($id:literal, $($name:ident = $value:expr),+ $(,)?) => {{
        let mut args = ::fluent_bundle::FluentArgs::new();
        $(args.set(stringify!($name), $value);)+
        $crate::i18n::translate($id, Some(&args))
    }};
}

pub(crate) use trf;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_translations_cover_the_english_messages() {
        let english = LANGUAGES[0].source;
        for language in &LANGUAGES[1..] {
            let bundle = language.bundle();
            for id in english.lines().filter_map(|line| {
                let (id, _) = line.split_once(" =")?;
                (!id.starts_with(char::is_whitespace) && !id.starts_with('#')).then_some(id)
            }) {
                assert!(bundle.has_message(id), "{} is missing {id}", language.code);
            }
        }
    }

    #[test]
    fn formats_vietnamese_arguments_and_falls_back_to_english() {
        let state = LocaleState::new();
        assert_eq!(state.current().code, "en");
        assert!(!state.set(Some("en")));
        assert!(state.set(Some("vi")));
        assert_eq!(state.current().code, "vi");
        assert!(!state.set(Some("vi")));

        let mut args = FluentArgs::new();
        args.set("count", 2);
        assert_eq!(
            state.translate("connected-count", Some(&args)),
            "2 VPN đã kết nối"
        );

        assert!(state.set(Some("unknown")));
        assert_eq!(state.current().code, "en");
        assert_eq!(
            state.translate("connected-count", Some(&args)),
            "2 connected"
        );

        let incomplete = Language::new("vi", "", "dummy = Thử");
        assert_eq!(
            format_message(incomplete.bundle(), "settings", None),
            "Settings"
        );
    }
}
