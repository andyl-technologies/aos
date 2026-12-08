//! Mutable UI state, expandable navigation trees, and tree builders.

use ratatui::widgets::ListState;

use crate::model::{DocCategory, DocEntry, DocIndex};

/// The repository-owned top-level tabs, switched with the `1` and `2` keys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Language,
    Functions,
}

impl Tab {
    /// All repository tabs in display order.
    pub(super) const ALL: [Tab; 2] = [Tab::Language, Tab::Functions];

    /// Returns this tab's position in the tab bar.
    pub(super) fn index(self) -> usize {
        match self {
            Tab::Language => 0,
            Tab::Functions => 1,
        }
    }

    /// Returns the human-readable tab title.
    pub(super) fn title(self) -> &'static str {
        match self {
            Tab::Language => "Language",
            Tab::Functions => "Functions",
        }
    }
}

/// A node in a navigation tree, stored in a flat arena indexed by `usize`.
pub(super) struct TreeNode {
    /// Display text (one path component, chapter, or topic name).
    pub(super) label: String,
    /// Nesting depth, used for indentation (0 = root).
    pub(super) depth: usize,
    /// Whether the node's children are currently shown.
    pub(super) expanded: bool,
    /// Arena indices of child nodes, in display order.
    pub(super) children: Vec<usize>,
    /// Index into the entries vec when this node is a documented leaf.
    pub(super) entry_idx: Option<usize>,
    /// Arena index of the parent node (`None` for roots).
    pub(super) parent: Option<usize>,
}

/// An expandable/collapsible tree plus its list-widget selection state.
///
/// `visible` is the flattened pre-order list of node indices that are
/// currently shown given each node's `expanded` flag; the ratatui
/// [`ListState`] selection indexes into `visible`.
pub(super) struct TreeState {
    pub(super) nodes: Vec<TreeNode>,
    pub(super) visible: Vec<usize>,
    pub(super) list_state: ListState,
}

impl TreeState {
    /// Creates a tree from arena nodes, selecting the first visible row.
    pub(super) fn new(nodes: Vec<TreeNode>) -> Self {
        let mut s = Self {
            nodes,
            visible: Vec::new(),
            list_state: ListState::default(),
        };
        s.rebuild_visible();
        if !s.visible.is_empty() {
            s.list_state.select(Some(0));
        }
        s
    }

    /// Recomputes the flattened list of visible rows after an expand/collapse.
    fn rebuild_visible(&mut self) {
        self.visible.clear();
        let roots: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| self.nodes[i].parent.is_none())
            .collect();
        for &root in &roots {
            self.collect_visible(root);
        }
    }

    /// Appends `idx` and (when expanded) its subtree to `visible`, pre-order.
    fn collect_visible(&mut self, idx: usize) {
        self.visible.push(idx);
        if self.nodes[idx].expanded {
            let children: Vec<usize> = self.nodes[idx].children.clone();
            for child in children {
                self.collect_visible(child);
            }
        }
    }

    /// Returns the arena index of the currently selected node, if any.
    pub(super) fn selected_node(&self) -> Option<usize> {
        self.list_state
            .selected()
            .and_then(|i| self.visible.get(i).copied())
    }

    /// Moves the selection one visible row down (clamped at the end).
    pub(super) fn move_down(&mut self) {
        if let Some(sel) = self.list_state.selected()
            && sel + 1 < self.visible.len()
        {
            self.list_state.select(Some(sel + 1));
        }
    }

    /// Moves the selection one visible row up (clamped at the start).
    pub(super) fn move_up(&mut self) {
        if let Some(sel) = self.list_state.selected()
            && sel > 0
        {
            self.list_state.select(Some(sel - 1));
        }
    }

    /// Toggles expansion of the selected node (no-op on leaves), keeping the
    /// selection in bounds after the visible row count changes.
    pub(super) fn toggle_expand(&mut self) {
        if let Some(node_idx) = self.selected_node()
            && !self.nodes[node_idx].children.is_empty()
        {
            self.nodes[node_idx].expanded = !self.nodes[node_idx].expanded;
            let sel_pos = self.list_state.selected();
            self.rebuild_visible();
            if let Some(pos) = sel_pos {
                let clamped = pos.min(self.visible.len().saturating_sub(1));
                self.list_state.select(Some(clamped));
            }
        }
    }
}

/// All mutable UI state for the browser, rebuilt once from the index.
///
/// The Functions tab has tree, list, and detail panes, while Language has a
/// tree and content pane. The search overlay state is shared across tabs.
pub(super) struct App {
    pub(super) tab: Tab,
    pub(super) lang_tree: TreeState,
    pub(super) func_tree: TreeState,
    pub(super) func_list: Vec<usize>,
    pub(super) func_list_state: ListState,
    pub(super) func_pane: u8, // 0=tree, 1=list, 2=detail
    pub(super) searching: bool,
    pub(super) search_query: String,
    pub(super) search_results: Vec<(usize, i64)>,
    pub(super) search_list_state: ListState,
    pub(super) detail_scroll: u16,
    pub(super) entries: Vec<DocEntry>,
    pub(super) lang_content: Vec<(String, String, String, String)>,
}

impl App {
    /// Builds the initial application state from the index: per-category
    /// navigation trees, the language content table, and the initial
    /// function list derived from the first tree selection.
    pub(super) fn new(index: &DocIndex) -> Self {
        let entries = index.entries.clone();
        let lang_tree = build_language_tree(&entries);
        let lang_content = build_language_content();

        let func_entries: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.category == DocCategory::Function)
            .map(|(i, _)| i)
            .collect();
        let func_tree = build_path_tree(&entries, &func_entries, 1);

        let func_list =
            Self::children_entries_for_tree(&func_tree, &entries, DocCategory::Function);
        let mut func_list_state = ListState::default();
        if !func_list.is_empty() {
            func_list_state.select(Some(0));
        }

        App {
            tab: Tab::Language,
            lang_tree,
            func_tree,
            func_list,
            func_list_state,
            func_pane: 0,
            searching: false,
            search_query: String::new(),
            search_results: Vec::new(),
            search_list_state: ListState::default(),
            detail_scroll: 0,
            entries,
            lang_content,
        }
    }

    /// Returns the entry indices of all leaves under the tree's selection.
    fn children_entries_for_tree(
        tree: &TreeState,
        entries: &[DocEntry],
        _cat: DocCategory,
    ) -> Vec<usize> {
        if let Some(node_idx) = tree.selected_node() {
            collect_leaf_entries(&tree.nodes, node_idx, entries)
        } else {
            Vec::new()
        }
    }

    /// Refreshes the middle function list after a tree selection change.
    pub(super) fn update_func_list(&mut self) {
        self.func_list =
            Self::children_entries_for_tree(&self.func_tree, &self.entries, DocCategory::Function);
        self.func_list_state = ListState::default();
        if !self.func_list.is_empty() {
            self.func_list_state.select(Some(0));
        }
        self.detail_scroll = 0;
    }

    /// Returns the entry selected in the Functions list, if any.
    pub(super) fn selected_func_entry(&self) -> Option<&DocEntry> {
        self.func_list_state
            .selected()
            .and_then(|i| self.func_list.get(i))
            .and_then(|&idx| self.entries.get(idx))
    }

    /// Returns the `(chapter, topic, summary, body)` to display on the Language tab.
    /// Selecting a chapter shows its first topic's content.
    pub(super) fn selected_lang_content(&self) -> Option<&(String, String, String, String)> {
        self.lang_tree.selected_node().and_then(|nid| {
            let node = &self.lang_tree.nodes[nid];
            if node.entry_idx.is_some() {
                let parent_idx = node.parent?;
                let chapter_name = &self.lang_tree.nodes[parent_idx].label;
                self.lang_content
                    .iter()
                    .find(|(ch, tp, _, _)| ch == chapter_name && tp == &node.label)
            } else if node.children.is_empty() {
                None
            } else {
                let first_child = *node.children.first()?;
                let child_node = &self.lang_tree.nodes[first_child];
                self.lang_content
                    .iter()
                    .find(|(ch, tp, _, _)| ch == &node.label && tp == &child_node.label)
            }
        })
    }
}

/// Builds the Language tab's chapter/topic tree from the static chapter
/// data, linking each topic to its `LanguageRef` entry when one exists.
pub(super) fn build_language_tree(entries: &[DocEntry]) -> TreeState {
    use crate::data::language::chapters;

    let mut nodes: Vec<TreeNode> = Vec::new();

    for chapter in chapters() {
        let chapter_idx = nodes.len();
        nodes.push(TreeNode {
            label: chapter.name.to_string(),
            depth: 0,
            expanded: true,
            children: Vec::new(),
            entry_idx: None,
            parent: None,
        });

        for topic in &chapter.topics {
            let topic_idx = nodes.len();
            let entry_idx = entries.iter().position(|entry| {
                entry.category == DocCategory::LanguageRef
                    && entry.section.as_deref() == Some(chapter.name.as_str())
                    && entry.summary == topic.summary
            });
            nodes.push(TreeNode {
                label: topic.name.to_string(),
                depth: 1,
                expanded: false,
                children: Vec::new(),
                entry_idx,
                parent: Some(chapter_idx),
            });
            nodes[chapter_idx].children.push(topic_idx);
        }
    }

    TreeState::new(nodes)
}

/// Flattens the static language data into `(chapter, topic, summary, body)` rows.
pub(super) fn build_language_content() -> Vec<(String, String, String, String)> {
    use crate::data::language::chapters;

    let mut content = Vec::new();
    for chapter in chapters() {
        for topic in &chapter.topics {
            content.push((
                chapter.name.to_string(),
                topic.name.to_string(),
                topic.summary.to_string(),
                topic.body.to_string(),
            ));
        }
    }
    content
}

/// Builds a navigation tree from the dotted paths of the given entries.
///
/// Each path component becomes a node, shared prefixes are merged, leaves
/// point back at their entry, and nodes shallower than `split_depth` start
/// expanded. Entries are sorted by path so sibling order is stable.
fn build_path_tree(entries: &[DocEntry], indices: &[usize], split_depth: usize) -> TreeState {
    struct Builder {
        nodes: Vec<TreeNode>,
        default_expand_depth: usize,
    }

    impl Builder {
        fn get_or_create(&mut self, parent: Option<usize>, label: &str, depth: usize) -> usize {
            if let Some(p) = parent {
                for &child in &self.nodes[p].children {
                    if self.nodes[child].label == label {
                        return child;
                    }
                }
            } else {
                for (i, n) in self.nodes.iter().enumerate() {
                    if n.parent.is_none() && n.label == label {
                        return i;
                    }
                }
            }

            let idx = self.nodes.len();
            self.nodes.push(TreeNode {
                label: label.to_string(),
                depth,
                expanded: depth < self.default_expand_depth,
                children: Vec::new(),
                entry_idx: None,
                parent,
            });
            if let Some(p) = parent {
                self.nodes[p].children.push(idx);
            }
            idx
        }
    }

    let mut sorted: Vec<usize> = indices.to_vec();
    sorted.sort_by(|&a, &b| entries[a].path.cmp(&entries[b].path));

    let mut builder = Builder {
        nodes: Vec::new(),
        default_expand_depth: split_depth,
    };

    for &entry_idx in &sorted {
        let path = &entries[entry_idx].path;
        let parts: Vec<&str> = path.split('.').collect();

        let mut parent: Option<usize> = None;
        for (depth, &part) in parts.iter().enumerate() {
            let is_leaf = depth == parts.len() - 1;
            let node_idx = builder.get_or_create(parent, part, depth);
            if is_leaf {
                builder.nodes[node_idx].entry_idx = Some(entry_idx);
            }
            parent = Some(node_idx);
        }
    }

    TreeState::new(builder.nodes)
}

/// Collects the entry indices of all leaves in the subtree at `node_idx`.
fn collect_leaf_entries(nodes: &[TreeNode], node_idx: usize, _entries: &[DocEntry]) -> Vec<usize> {
    let mut result = Vec::new();
    collect_leaves_recursive(nodes, node_idx, &mut result);
    result
}

/// Depth-first helper for [`collect_leaf_entries`].
fn collect_leaves_recursive(nodes: &[TreeNode], idx: usize, result: &mut Vec<usize>) {
    if let Some(entry_idx) = nodes[idx].entry_idx {
        result.push(entry_idx);
    }
    for &child in &nodes[idx].children {
        collect_leaves_recursive(nodes, child, result);
    }
}
