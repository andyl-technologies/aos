//! Declarative forms: fields, steps, validation, and their HTML.
//!
//! An action describes its form as data. This module turns that description
//! into accessible markup, validates submissions against the same description,
//! and marks up the hooks `hub.js` uses to check fields while people type,
//! suggest values, and walk through steps one at a time. Everything still works
//! as one long page when scripts are unavailable.

use std::collections::BTreeMap;

use maud::{Html, html};

use super::values::{UNIT_SUFFIX, Values};

/// Field name to correction, for one submission.
pub(crate) type Errors = BTreeMap<String, String>;

/// One choice in a select, radio group, or checkbox group.
#[derive(Clone, Debug)]
pub(crate) struct Choice {
    /// Submitted value.
    pub(crate) value: String,
    /// Visible label.
    pub(crate) label: String,
    /// Consequence of choosing it; empty when the label is enough.
    pub(crate) about: String,
    /// Heading for grouped choices; empty for none.
    pub(crate) group: String,
}

impl Choice {
    /// Builds a choice whose label needs no explanation.
    pub(crate) fn new(value: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            label: label.into(),
            about: String::new(),
            group: String::new(),
        }
    }

    /// Explains what choosing this option does.
    pub(crate) fn about(mut self, about: impl Into<String>) -> Self {
        self.about = about.into();
        self
    }

    /// Lists the choice under a heading.
    pub(crate) fn group(mut self, group: impl Into<String>) -> Self {
        self.group = group.into();
        self
    }
}

/// A live suggestion for a combobox.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct Suggestion {
    /// Value placed in the field.
    pub(crate) value: String,
    /// Primary text.
    pub(crate) label: String,
    /// Secondary text that tells similar choices apart.
    pub(crate) about: String,
}

/// Format rules shared by the browser hints and the server check.
#[derive(Clone, Debug)]
pub(crate) enum Rule {
    /// A lowercase name used in URLs.
    Slug,
    /// An email address.
    Email,
    /// A DNS hostname without scheme or port.
    Hostname,
    /// An absolute `https://` URL.
    HttpsUrl,
    /// A whole number inside an inclusive range.
    Range(i64, i64),
    /// At most this many characters.
    MaxLength(usize),
}

impl Rule {
    fn check(&self, value: &str) -> Result<(), String> {
        let valid = match self {
            Self::Slug => is_slug(value),
            Self::Email => is_email(value),
            Self::Hostname => is_hostname(value),
            Self::HttpsUrl => url::Url::parse(value)
                .is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some()),
            Self::Range(low, high) => value
                .parse::<i64>()
                .is_ok_and(|number| (*low..=*high).contains(&number)),
            Self::MaxLength(limit) => value.chars().count() <= *limit,
        };
        if valid {
            Ok(())
        } else {
            Err(self.advice(value))
        }
    }

    fn advice(&self, value: &str) -> String {
        match self {
            Self::Slug => {
                let suggestion = slugify(value);
                let rule = "Use lowercase letters, numbers, hyphens, underscores, or periods.";
                if suggestion.is_empty() || suggestion == value {
                    rule.to_string()
                } else {
                    format!("{rule} For example: {suggestion}")
                }
            }
            Self::Email => "Enter a complete email address, like name@example.com.".to_string(),
            Self::Hostname if value.contains("://") => {
                "Leave off the https:// part. Enter only the hostname, like packages.example.com."
                    .to_string()
            }
            Self::Hostname => "Enter a hostname, like packages.example.com.".to_string(),
            Self::HttpsUrl => "Enter a full address that starts with https://.".to_string(),
            Self::Range(low, high) => format!("Enter a whole number from {low} to {high}."),
            Self::MaxLength(limit) => format!(
                "Shorten this to {limit} characters. It's {} now.",
                value.chars().count()
            ),
        }
    }
}

/// Input control for a field.
#[derive(Clone, Debug)]
pub(crate) enum Control {
    /// Single-line text.
    Text,
    /// Multi-line text, monospaced when it holds machine-readable content.
    Area { rows: u8, code: bool },
    /// Write-only secret, never rendered back.
    Secret,
    /// Single-line text with live suggestions from the action.
    Combobox,
    /// Drop-down, for long lists of plain choices.
    Select(Vec<Choice>),
    /// Cards, for a few choices that each need explaining.
    Cards(Vec<Choice>),
    /// Any number of choices.
    Checks(Vec<Choice>),
    /// One on/off switch.
    Switch,
    /// A number with a unit picker, submitted as amount and multiplier.
    Quantity(&'static [(i64, &'static str)]),
    /// A calendar date (`YYYY-MM-DD`).
    Date,
    /// A value carried through the flow without being shown.
    Hidden,
}

/// Units offered for lengths of time.
pub(crate) const DURATION_UNITS: &[(i64, &str)] = &[
    (86_400, "days"),
    (3_600, "hours"),
    (60, "minutes"),
    (1, "seconds"),
];

/// Units offered for storage sizes.
pub(crate) const SIZE_UNITS: &[(i64, &str)] = &[
    (1_073_741_824, "GiB"),
    (1_099_511_627_776, "TiB"),
    (1_048_576, "MiB"),
    (1_024, "KiB"),
    (1, "bytes"),
];

/// One labelled input and everything that guides a person through it.
#[derive(Clone, Debug)]
pub(crate) struct Field {
    pub(crate) name: &'static str,
    pub(crate) label: String,
    control: Control,
    hint: String,
    help: Option<String>,
    placeholder: String,
    value: Vec<String>,
    required: bool,
    rules: Vec<Rule>,
    when: Option<(&'static str, Vec<&'static str>)>,
}

impl Field {
    /// Builds a field with an explicit control.
    pub(crate) fn new(name: &'static str, label: impl Into<String>, control: Control) -> Self {
        Self {
            name,
            label: label.into(),
            control,
            hint: String::new(),
            help: None,
            placeholder: String::new(),
            value: Vec::new(),
            required: false,
            rules: Vec::new(),
            when: None,
        }
    }

    /// Builds a single-line text field.
    pub(crate) fn text(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Text)
    }

    /// Builds a multi-line prose field.
    pub(crate) fn area(name: &'static str, label: impl Into<String>, rows: u8) -> Self {
        Self::new(name, label, Control::Area { rows, code: false })
    }

    /// Builds a multi-line field for keys, configuration, or lists.
    pub(crate) fn code(name: &'static str, label: impl Into<String>, rows: u8) -> Self {
        Self::new(name, label, Control::Area { rows, code: true })
    }

    /// Builds a write-only secret field.
    pub(crate) fn secret(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Secret)
    }

    /// Builds a text field whose values are suggested by the action.
    pub(crate) fn combobox(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Combobox)
    }

    /// Builds a drop-down.
    pub(crate) fn select(
        name: &'static str,
        label: impl Into<String>,
        choices: Vec<Choice>,
    ) -> Self {
        Self::new(name, label, Control::Select(choices))
    }

    /// Builds a group of explained, mutually exclusive cards.
    pub(crate) fn cards(
        name: &'static str,
        label: impl Into<String>,
        choices: Vec<Choice>,
    ) -> Self {
        Self::new(name, label, Control::Cards(choices))
    }

    /// Builds a checkbox group.
    pub(crate) fn checks(
        name: &'static str,
        label: impl Into<String>,
        choices: Vec<Choice>,
    ) -> Self {
        Self::new(name, label, Control::Checks(choices))
    }

    /// Builds an on/off switch.
    pub(crate) fn switch(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Switch)
    }

    /// Builds a length of time, read back with [`Values::quantity`].
    pub(crate) fn duration(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Quantity(DURATION_UNITS))
    }

    /// Builds a storage size, read back with [`Values::quantity`].
    pub(crate) fn size(name: &'static str, label: impl Into<String>) -> Self {
        Self::new(name, label, Control::Quantity(SIZE_UNITS))
    }

    /// Builds a hidden value.
    pub(crate) fn hidden(name: &'static str, value: impl Into<String>) -> Self {
        Self::new(name, "", Control::Hidden).value(value)
    }

    /// Adds a one-line hint that is always visible.
    pub(crate) fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    /// Adds a longer explanation behind a help button.
    pub(crate) fn help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Adds an example. It must never be the only place a rule is explained.
    pub(crate) fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = placeholder.into();
        self
    }

    /// Sets the current or default value.
    pub(crate) fn value(mut self, value: impl Into<String>) -> Self {
        self.value = vec![value.into()];
        self
    }

    /// Sets the current or default selections of a checkbox group.
    pub(crate) fn selected(mut self, values: Vec<String>) -> Self {
        self.value = values;
        self
    }

    /// Sets whether a switch starts on.
    pub(crate) fn on(self, on: bool) -> Self {
        self.value(if on { "on" } else { "" })
    }

    /// Sets a quantity in its base unit; blank when zero or negative.
    pub(crate) fn base_units(self, amount: i64) -> Self {
        if amount > 0 {
            self.value(amount.to_string())
        } else {
            self
        }
    }

    /// Requires a value.
    pub(crate) fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// Adds a format rule, checked in the browser and again on the server.
    pub(crate) fn rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Shows and validates the field only while another field has a value.
    ///
    /// Switches compare as `on` or an empty string.
    pub(crate) fn when(mut self, field: &'static str, values: &[&'static str]) -> Self {
        self.when = Some((field, values.to_vec()));
        self
    }

    fn applies(&self, values: &Values) -> bool {
        self.when
            .as_ref()
            .is_none_or(|(field, accepted)| accepted.contains(&values.get(field)))
    }

    fn check(&self, values: &Values) -> Result<(), String> {
        let is_group = matches!(self.control, Control::Checks(_));
        let value = values.get(self.name);
        let blank = if is_group {
            values.list(self.name).is_empty()
        } else {
            value.is_empty()
        };
        if blank {
            return if self.required {
                Err(self.missing_advice())
            } else {
                Ok(())
            };
        }

        match &self.control {
            Control::Quantity(_) if values.quantity(self.name).is_none() => {
                return Err("Enter a whole number that isn't negative.".to_string());
            }
            Control::Select(choices) | Control::Cards(choices)
                if !choices.iter().any(|choice| choice.value == value) =>
            {
                return Err("Choose one of the available options.".to_string());
            }
            _ => {}
        }
        self.rules.iter().try_for_each(|rule| rule.check(value))
    }

    fn missing_advice(&self) -> String {
        match self.control {
            Control::Select(_) | Control::Cards(_) => "Choose an option.".to_string(),
            Control::Checks(_) => "Choose at least one.".to_string(),
            Control::Switch => "Confirm this to continue.".to_string(),
            // Labels may be questions or verbs, so none is quoted here. The
            // summary at the top already names the field.
            _ => "Fill this in to continue.".to_string(),
        }
    }

    fn current(&self, values: &Values) -> Vec<String> {
        if values.submitted() || values.contains(self.name) {
            values
                .pairs()
                .filter(|(name, _)| *name == self.name)
                .map(|(_, value)| value.to_string())
                .collect()
        } else {
            self.value.clone()
        }
    }

    fn render(&self, values: &Values, errors: &Errors) -> Html {
        let current = self.current(values);
        let first = current.first().map_or("", String::as_str);
        if matches!(self.control, Control::Hidden) {
            return html! { input type="hidden" name=(self.name) value=(first); };
        }

        let error = errors.get(self.name);
        let id = format!("f-{}", self.name);
        let described = format!("{id}-hint {id}-error");
        let when = self
            .when
            .as_ref()
            .map(|(field, accepted)| format!("{field}={}", accepted.join("|")));
        let grouped = matches!(self.control, Control::Cards(_) | Control::Checks(_));

        let body = html! {
            @match &self.control {
                Control::Text | Control::Combobox | Control::Date => {
                    input.input id=(id) name=(self.name) type=(self.input_type()) value=(first)
                        placeholder=[(!self.placeholder.is_empty()).then_some(&self.placeholder)]
                        aria-describedby=(described) aria-invalid=[error.map(|_| "true")]
                        required[self.required] maxlength=[self.max_length()]
                        autocomplete="off" spellcheck="false" autocapitalize="none"
                        data-combobox[matches!(self.control, Control::Combobox)];
                }
                Control::Area { rows, code } => {
                    textarea.input.code[*code] id=(id) name=(self.name) rows=(rows)
                        placeholder=[(!self.placeholder.is_empty()).then_some(&self.placeholder)]
                        aria-describedby=(described) aria-invalid=[error.map(|_| "true")]
                        required[self.required] maxlength=[self.max_length()]
                        spellcheck=(if *code { "false" } else { "true" }) {
                        // A newline directly after the tag is dropped by the
                        // parser, so emit one to protect a leading blank line.
                        "\n" (first)
                    }
                }
                Control::Secret => {
                    input.input id=(id) name=(self.name) type="password" autocomplete="new-password"
                        placeholder=[(!self.placeholder.is_empty()).then_some(&self.placeholder)]
                        aria-describedby=(described) aria-invalid=[error.map(|_| "true")]
                        required[self.required] data-secret;
                }
                Control::Select(choices) => {
                    select.input id=(id) name=(self.name) aria-describedby=(described)
                        aria-invalid=[error.map(|_| "true")] required[self.required] {
                        @if first.is_empty() && !choices.iter().any(|choice| choice.value.is_empty()) {
                            option value="" selected { "Choose…" }
                        }
                        @for choice in choices {
                            option value=(choice.value) selected[choice.value == first] {
                                (choice.label)
                                @if !choice.about.is_empty() { " — " (choice.about) }
                            }
                        }
                    }
                }
                Control::Cards(choices) => {
                    div.cards {
                        @for choice in choices {
                            label.card-choice {
                                input type="radio" name=(self.name) value=(choice.value)
                                    checked[choice.value == first] required[self.required];
                                span.card-text {
                                    strong { (choice.label) }
                                    @if !choice.about.is_empty() { span { (choice.about) } }
                                }
                            }
                        }
                    }
                }
                Control::Checks(choices) => (render_checks(self.name, choices, &current)),
                Control::Switch => {
                    input.switch id=(id) name=(self.name) type="checkbox" role="switch" value="on"
                        checked[matches!(first, "on" | "true")] aria-describedby=(described)
                        aria-invalid=[error.map(|_| "true")];
                }
                Control::Quantity(units) => (self.render_quantity(units, first, values, &id, &described, error.is_some())),
                Control::Hidden => {}
            }
        };
        let hint = html! {
            div.field-hint id=(format!("{id}-hint")) { (self.hint) }
        };
        let error = html! {
            div.field-error id=(format!("{id}-error")) data-error-for=(self.name) aria-live="polite" {
                @if let Some(error) = error { (error) }
            }
        };
        let optional = !self.required && !matches!(self.control, Control::Switch);
        let rules = self.client_rules();

        html! {
            @if grouped {
                fieldset.field.field-group.invalid[!errors.get(self.name).is_none()] data-field=(self.name) data-when=[when] data-required[self.required] {
                    legend.field-label {
                        (self.label) @if optional { span.optional { "Optional" } } (help_button(&id, self.help.as_deref()))
                    }
                    (hint) (body) (error)
                }
            } @else {
                div.field.field-switch[matches!(self.control, Control::Switch)].invalid[errors.contains_key(self.name)]
                    data-field=(self.name) data-when=[when] data-required[self.required] data-rules=[rules] {
                    div.field-label {
                        label for=(id) { (self.label) }
                        @if optional { span.optional { "Optional" } }
                        (help_button(&id, self.help.as_deref()))
                    }
                    (hint) (body) (error)
                }
            }
        }
    }

    /// Serializes format rules so `hub.js` can validate locally before hitting the server.
    fn client_rules(&self) -> Option<String> {
        if self.rules.is_empty() {
            return None;
        }
        let tokens: Vec<String> = self
            .rules
            .iter()
            .map(|rule| match rule {
                Rule::Slug => "slug".to_string(),
                Rule::Email => "email".to_string(),
                Rule::Hostname => "hostname".to_string(),
                Rule::HttpsUrl => "https-url".to_string(),
                Rule::Range(low, high) => format!("range:{low}:{high}"),
                Rule::MaxLength(limit) => format!("max:{limit}"),
            })
            .collect();
        Some(tokens.join(","))
    }

    fn render_quantity(
        &self,
        units: &[(i64, &str)],
        first: &str,
        values: &Values,
        id: &str,
        described: &str,
        invalid: bool,
    ) -> Html {
        let unit_name = format!("{}{UNIT_SUFFIX}", self.name);
        let (amount, unit) = match values.integer(&unit_name) {
            Some(unit) => (first.to_string(), unit),
            None => best_unit(first, units),
        };
        html! {
            div.quantity {
                input.input id=(id) name=(self.name) type="number" min="0" step="1" inputmode="numeric"
                    value=(amount) required[self.required] aria-describedby=(described)
                    aria-invalid=[invalid.then_some("true")];
                select.input name=(unit_name) aria-label=(format!("Unit for {}", lower_first(&self.label))) {
                    @for (multiplier, label) in units {
                        option value=(multiplier) selected[*multiplier == unit] { (label) }
                    }
                }
            }
        }
    }

    fn input_type(&self) -> &'static str {
        match self.control {
            Control::Date => "date",
            _ if self.rules.iter().any(|rule| matches!(rule, Rule::Email)) => "email",
            _ if self.rules.iter().any(|rule| matches!(rule, Rule::HttpsUrl)) => "url",
            _ if self
                .rules
                .iter()
                .any(|rule| matches!(rule, Rule::Range(..))) =>
            {
                "number"
            }
            _ => "text",
        }
    }

    fn max_length(&self) -> Option<usize> {
        self.rules.iter().find_map(|rule| match rule {
            Rule::MaxLength(limit) => Some(*limit),
            _ => None,
        })
    }
}

fn render_checks(name: &str, choices: &[Choice], current: &[String]) -> Html {
    let mut groups: Vec<&str> = Vec::new();
    for choice in choices {
        if !groups.contains(&choice.group.as_str()) {
            groups.push(&choice.group);
        }
    }
    html! {
        div.checks {
            @for group in groups {
                div.check-group {
                    @if !group.is_empty() { h4 { (group) } }
                    @for choice in choices.iter().filter(|choice| choice.group == group) {
                        label.check {
                            input type="checkbox" name=(name) value=(choice.value) checked[current.contains(&choice.value)];
                            span {
                                (choice.label)
                                @if !choice.about.is_empty() { small { (choice.about) } }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Renders a help button and its popover, placed beside a label, never in it.
///
/// Nesting the button inside the label would make it, rather than the input,
/// the labelled control.
pub(crate) fn help_button(id: &str, help: Option<&str>) -> Html {
    html! {
        @if let Some(help) = help {
            button.help type="button" popovertarget=(format!("{id}-help")) aria-label="More information" { "?" }
            div.help-card id=(format!("{id}-help")) popover { (help) }
        }
    }
}

fn best_unit(value: &str, units: &[(i64, &str)]) -> (String, i64) {
    let default_unit = units.first().map_or(1, |(unit, _)| *unit);
    let Some(amount) = value.parse::<i64>().ok().filter(|amount| *amount > 0) else {
        return (value.to_string(), default_unit);
    };
    units
        .iter()
        .map(|(unit, _)| *unit)
        .filter(|unit| amount % unit == 0)
        .max()
        .map_or((amount.to_string(), 1), |unit| {
            ((amount / unit).to_string(), unit)
        })
}

/// One screen of a guided form.
#[derive(Clone, Debug, Default)]
pub(crate) struct Step {
    title: String,
    fields: Vec<Field>,
    aside: Option<Html>,
}

impl Step {
    /// Starts a step.
    pub(crate) fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    /// Adds a field.
    pub(crate) fn field(mut self, field: Field) -> Self {
        self.fields.push(field);
        self
    }

    /// Adds supporting material, such as a diagram, above the fields.
    pub(crate) fn aside(mut self, aside: Html) -> Self {
        self.aside = Some(aside);
        self
    }
}

/// A complete guided form.
#[derive(Clone, Debug, Default)]
pub(crate) struct Form {
    pub(crate) title: String,
    pub(crate) steps: Vec<Step>,
    pub(crate) submit: String,
    pub(crate) cancel: String,
}

impl Form {
    /// Starts a form. `cancel` is where leaving it returns to.
    pub(crate) fn new(title: impl Into<String>, cancel: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            cancel: cancel.into(),
            submit: "Review changes".to_string(),
            ..Self::default()
        }
    }

    /// Overrides the submit label.
    pub(crate) fn submit(mut self, submit: impl Into<String>) -> Self {
        self.submit = submit.into();
        self
    }

    /// Adds a step.
    pub(crate) fn step(mut self, step: Step) -> Self {
        self.steps.push(step);
        self
    }

    /// Adds a field to the last step, creating an untitled one if needed.
    pub(crate) fn field(mut self, field: Field) -> Self {
        if self.steps.is_empty() {
            self.steps.push(Step::default());
        }
        if let Some(step) = self.steps.last_mut() {
            step.fields.push(field);
        }
        self
    }

    /// Checks every applicable field against its own rules.
    pub(crate) fn check(&self, values: &Values) -> Errors {
        self.fields()
            .filter(|field| field.applies(values))
            .filter_map(|field| {
                field
                    .check(values)
                    .err()
                    .map(|error| (field.name.to_string(), error))
            })
            .collect()
    }

    fn fields(&self) -> impl Iterator<Item = &Field> {
        self.steps.iter().flat_map(|step| &step.fields)
    }

    /// Returns whether a field holds a secret, which must never be echoed.
    pub(crate) fn is_secret(&self, name: &str) -> bool {
        self.fields()
            .any(|field| field.name == name && matches!(field.control, Control::Secret))
    }

    /// Returns whether any field holds a secret.
    pub(crate) fn has_secrets(&self) -> bool {
        self.fields()
            .any(|field| matches!(field.control, Control::Secret))
    }

    /// Returns whether the form only asks for confirmation.
    pub(crate) fn only_confirms(&self) -> bool {
        self.fields()
            .all(|field| matches!(field.control, Control::Hidden))
    }

    /// Returns the visible label of a field.
    pub(crate) fn label(&self, name: &str) -> Option<&str> {
        self.fields()
            .find(|field| field.name == name)
            .map(|field| field.label.as_str())
    }

    /// Renders the form. Unknown error keys appear only in the summary.
    pub(crate) fn render(&self, csrf: &str, values: &Values, errors: &Errors) -> Html {
        let guided = self.steps.len() > 1;
        html! {
            @if !errors.is_empty() { (self.error_summary(errors)) }
            form.action-form method="post" novalidate data-action-form data-steps[guided] {
                input type="hidden" name="csrf" value=(csrf);
                @if guided {
                    ol.step-rail aria-label="Steps" {
                        @for (index, step) in self.steps.iter().enumerate() {
                            li data-step-marker=(index) { span.step-number { (index + 1) } (step.title) }
                        }
                        li { span.step-number { (self.steps.len() + 1) } "Review" }
                    }
                }
                @for (index, step) in self.steps.iter().enumerate() {
                    section.form-step data-step=(index) {
                        @if !step.title.is_empty() { h2 tabindex="-1" { (step.title) } }
                        @if let Some(aside) = &step.aside { (aside) }
                        @for field in &step.fields { (field.render(values, errors)) }
                    }
                }
                div.form-actions {
                    button.button.secondary type="button" data-step-back hidden { "Back" }
                    button.button type="button" data-step-next hidden { "Continue" }
                    button.button type="submit" name="_intent" value="review" data-step-submit { (self.submit) }
                    a.button.quiet href=(self.cancel) { "Cancel" }
                }
            }
        }
    }

    fn error_summary(&self, errors: &Errors) -> Html {
        let count = errors.len();
        html! {
            div.notice.notice-bad role="alert" tabindex="-1" data-focus {
                strong.notice-title {
                    @if count == 1 { "One thing needs correcting" } @else { (count) " things need correcting" }
                }
                ul {
                    @for (name, error) in errors {
                        li {
                            @if let Some(label) = self.label(name) {
                                a href=(format!("#f-{name}")) { (label) } " "
                            }
                            (error)
                        }
                    }
                }
            }
        }
    }
}

fn lower_first(text: &str) -> String {
    // Keep acronyms such as "URL" and "DNS name" intact.
    let mut characters = text.chars();
    match (characters.next(), characters.next()) {
        (Some(first), Some(second)) if second.is_lowercase() || second == ' ' => {
            first.to_lowercase().collect::<String>() + &text[first.len_utf8()..]
        }
        _ => text.to_string(),
    }
}

fn is_slug(value: &str) -> bool {
    value.len() <= 128
        && !matches!(value, "" | "." | "..")
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}

/// Turns a display name into a lowercase name that is safe in URLs.
pub(crate) fn slugify(value: &str) -> String {
    let mut slug = String::new();
    for character in value.trim().chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '_' | '.') {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    slug.trim_matches(['-', '.']).to_string()
}

fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    !local.is_empty() && !value.contains(char::is_whitespace) && is_hostname(domain)
}

fn is_hostname(value: &str) -> bool {
    let value = value.trim_end_matches('.');
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> Form {
        Form::new("Example", "/")
            .field(Field::text("name", "Name").required().rule(Rule::Slug))
            .field(Field::switch("custom", "Use a custom domain"))
            .field(
                Field::text("host", "Hostname")
                    .required()
                    .rule(Rule::Hostname)
                    .when("custom", &["on"]),
            )
            .field(Field::secret("token", "Token"))
            .field(Field::duration("ttl", "Lifetime").base_units(7_776_000))
    }

    #[test]
    fn hidden_fields_are_not_validated() {
        assert!(form().check(&Values::from_body(b"name=ok")).is_empty());
        let errors = form().check(&Values::from_body(b"name=ok&custom=on"));
        assert_eq!(
            errors.get("host").map(String::as_str),
            Some("Fill this in to continue.")
        );
    }

    #[test]
    fn corrections_propose_a_usable_value() {
        let errors = form().check(&Values::from_body(b"name=My+Registry%21"));
        assert!(errors["name"].ends_with("For example: my-registry"));
    }

    #[test]
    fn secrets_are_never_rendered_back_and_markup_is_escaped() {
        let values = Values::from_body(b"name=%3Cscript%3E&token=hunter2");
        let page = form().render("csrf", &values, &Errors::new()).into_string();
        assert!(!page.contains("hunter2"));
        assert!(!page.contains("<script>"));
    }

    #[test]
    fn quantities_open_in_their_most_readable_unit() {
        let page = form()
            .render("csrf", &Values::default(), &Errors::new())
            .into_string();
        assert!(page.contains("value=\"90\""));
        assert!(page.contains("<option value=\"86400\" selected>days</option>"));
    }
}
