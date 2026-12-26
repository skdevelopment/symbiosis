//! Semantic Accessibility (AX) Recipe cache (`RecipeStore`).
//!
//! Stores proven multi-step AX sequences in an LRU cache bounded by `(app_identity, intent_key)`
//! so repeated tasks replay in milliseconds without LLM calls. If any control drifts (missing,
//! disabled, role changed, or negation-polarity mismatch), replay aborts cleanly and hands off
//! to the streaming planner mid-task.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ActionKind, ControlNode, ControlRole, Origin, TargetRef};
use thiserror::Error;

use crate::grounding::{fuzzy_label_score, has_negation_parity, normalize_label};

/// Default maximum number of semantic AX recipes held in memory.
pub const DEFAULT_RECIPE_CAPACITY: usize = 256;

/// Number of observed control drifts before a recipe is evicted automatically.
pub const DEFAULT_MAX_RECIPE_DRIFTS: u32 = 2;

/// Normalized LRU key binding a recipe to a specific application and user intent.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecipeKey {
    pub app_identity: String,
    pub intent_key: String,
}

impl RecipeKey {
    pub fn new(app_name: &str, intent: &str) -> Self {
        Self {
            app_identity: normalize_label(app_name),
            intent_key: normalize_label(intent),
        }
    }
}

/// Single step inside a proven Semantic AX Recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeStep {
    pub action_kind: ActionKind,
    pub control_role: Option<ControlRole>,
    pub control_label: Option<String>,
    pub app_name: String,
    pub domain: Option<String>,
    pub payload: Option<String>,
    #[serde(default)]
    pub semantic_tags: Vec<String>,
    /// Hint that best-effort background invocation (`AXPress`/`Invoke`) may be tried opportunistically.
    #[serde(default)]
    pub prefer_background: bool,
}

impl RecipeStep {
    /// Converts a successfully executed [`Action`] (and optional matched [`ControlNode`]) into a
    /// portable semantic recipe step. Returns `None` for password fields or non-cacheable actions.
    pub fn from_executed(action: &Action, control: Option<&ControlNode>) -> Option<Self> {
        if matches!(
            action.kind,
            ActionKind::CredentialAccess | ActionKind::ShellCommand | ActionKind::Pay
        ) {
            return None;
        }
        if action.target.as_ref().is_some_and(|t| t.is_password_field)
            || control.is_some_and(|c| c.is_password || c.role == ControlRole::PasswordField)
        {
            return None;
        }

        let target = action.target.as_ref();
        let app_name = target.map_or_else(|| "Desktop".to_owned(), |t| t.app_name.clone());
        let control_label = control
            .map(|c| c.label.clone())
            .or_else(|| target.and_then(|t| t.label.clone()));
        let control_role = control.map(|c| c.role);

        Some(Self {
            action_kind: action.kind,
            control_role,
            control_label,
            app_name,
            domain: target.and_then(|t| t.domain.clone()),
            payload: action.payload.clone(),
            semantic_tags: action.semantic_tags.clone(),
            prefer_background: matches!(
                control_role,
                Some(ControlRole::Button | ControlRole::CheckBox | ControlRole::MenuItem)
            ),
        })
    }
}

/// Cached multi-step semantic AX sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxRecipe {
    pub id: String,
    pub key: RecipeKey,
    pub steps: Vec<RecipeStep>,
    pub success_count: u64,
    pub drift_count: u32,
    pub last_used_ms: u64,
}

/// Drift errors triggering graceful mid-task fallback to the streaming planner.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecipeDriftError {
    #[error("app identity drifted: recipe expects '{expected}', active app is '{actual}'")]
    AppMismatch { expected: String, actual: String },
    #[error("required AX control '{label}' ({role:?}) missing or disabled")]
    ControlMissing {
        label: String,
        role: Option<ControlRole>,
    },
    #[error("matched AX control '{0}' became a password field")]
    PasswordControlEncountered(String),
}

/// Outcome of attempting to replay an [`AxRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "replay_outcome", rename_all = "snake_case")]
pub enum RecipeReplayOutcome {
    /// All steps resolved and executed cleanly with zero planner calls.
    Replayed {
        recipe_id: String,
        steps_executed: usize,
    },
    /// A control drifted or failed verification mid-sequence; orchestrator should resume via planner.
    FallbackToPlanner {
        recipe_id: String,
        completed_steps: usize,
        failed_step_index: usize,
        reason: String,
    },
}

/// Bounded LRU store of proven Semantic AX Recipes.
#[derive(Debug, Clone)]
pub struct RecipeStore {
    max_entries: usize,
    max_drifts: u32,
    next_id: u64,
    recipes: HashMap<RecipeKey, AxRecipe>,
    lru: VecDeque<RecipeKey>,
}

impl Default for RecipeStore {
    fn default() -> Self {
        Self::new(DEFAULT_RECIPE_CAPACITY)
    }
}

impl RecipeStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_drifts: DEFAULT_MAX_RECIPE_DRIFTS,
            next_id: 0,
            recipes: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.recipes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.recipes.is_empty()
    }

    /// Records a proven multi-step AX sequence into the bounded LRU store.
    pub fn record_proven(
        &mut self,
        app_name: &str,
        intent: &str,
        steps: Vec<RecipeStep>,
        now_ms: u64,
    ) -> Option<String> {
        if steps.is_empty() {
            return None;
        }
        let key = RecipeKey::new(app_name, intent);
        if key.intent_key.is_empty() {
            return None;
        }

        if let Some(existing) = self.recipes.get_mut(&key) {
            existing.steps = steps;
            existing.success_count = existing.success_count.saturating_add(1);
            existing.drift_count = 0;
            existing.last_used_ms = now_ms;
            let id = existing.id.clone();
            self.touch(&key);
            return Some(id);
        }

        if self.recipes.len() >= self.max_entries
            && let Some(evicted) = self.lru.pop_front()
        {
            self.recipes.remove(&evicted);
        }

        self.next_id = self.next_id.saturating_add(1);
        let id = format!("recipe-{}", self.next_id);
        let recipe = AxRecipe {
            id: id.clone(),
            key: key.clone(),
            steps,
            success_count: 1,
            drift_count: 0,
            last_used_ms: now_ms,
        };
        self.recipes.insert(key.clone(), recipe);
        self.lru.push_back(key);
        Some(id)
    }

    /// Looks up a cached recipe for `(app_name, intent)` and refreshes its LRU position.
    pub fn lookup(&mut self, app_name: &str, intent: &str, now_ms: u64) -> Option<AxRecipe> {
        let key = RecipeKey::new(app_name, intent);
        if let Some(recipe) = self.recipes.get_mut(&key) {
            recipe.last_used_ms = now_ms;
            let cloned = recipe.clone();
            self.touch(&key);
            return Some(cloned);
        }
        None
    }

    /// Marks a recipe replay as successful.
    pub fn record_success(&mut self, key: &RecipeKey, now_ms: u64) {
        if let Some(recipe) = self.recipes.get_mut(key) {
            recipe.success_count = recipe.success_count.saturating_add(1);
            recipe.drift_count = 0;
            recipe.last_used_ms = now_ms;
            self.touch(key);
        }
    }

    /// Records a control drift against `key`, evicting the recipe once `max_drifts` is reached.
    pub fn record_drift(&mut self, key: &RecipeKey) -> bool {
        let should_evict = if let Some(recipe) = self.recipes.get_mut(key) {
            recipe.drift_count = recipe.drift_count.saturating_add(1);
            recipe.drift_count >= self.max_drifts
        } else {
            false
        };
        if should_evict {
            self.recipes.remove(key);
            self.lru.retain(|k| k != key);
        }
        should_evict
    }

    /// Resolves a single [`RecipeStep`] against live A11y controls, checking role, label,
    /// negation parity, app identity, and password-field exclusion.
    pub fn resolve_step(
        &self,
        step: &RecipeStep,
        controls: &[ControlNode],
        active_window_id: &str,
        active_app: &str,
        recipe_id: &str,
        step_index: usize,
    ) -> Result<(Action, Option<ControlNode>), RecipeDriftError> {
        let expected_app = normalize_label(&step.app_name);
        let actual_app = normalize_label(active_app);
        if !expected_app.is_empty()
            && expected_app != "desktop"
            && (actual_app.is_empty()
                || (!actual_app.contains(&expected_app) && !expected_app.contains(&actual_app)))
        {
            return Err(RecipeDriftError::AppMismatch {
                expected: step.app_name.clone(),
                actual: active_app.to_owned(),
            });
        }

        // Actions that target a named AX control must resolve cleanly on the live tree.
        if let Some(label) = &step.control_label {
            let norm_label = normalize_label(label);
            let mut best: Option<(&ControlNode, f32)> = None;

            for node in controls {
                if !node.enabled {
                    continue;
                }
                if let Some(req_role) = step.control_role
                    && node.role != req_role
                {
                    continue;
                }
                if !has_negation_parity(label, &node.label) {
                    continue;
                }
                let score = fuzzy_label_score(&norm_label, &node.label);
                if score >= 0.80 {
                    if node.is_password || node.role == ControlRole::PasswordField {
                        return Err(RecipeDriftError::PasswordControlEncountered(
                            node.label.clone(),
                        ));
                    }
                    if best.is_none_or(|(_, s)| score > s) {
                        best = Some((node, score));
                    }
                }
            }

            let Some((matched, _)) = best else {
                return Err(RecipeDriftError::ControlMissing {
                    label: label.clone(),
                    role: step.control_role,
                });
            };

            let mut tags = step.semantic_tags.clone();
            if !tags.iter().any(|t| t == "ax_recipe") {
                tags.push("ax_recipe".to_owned());
            }

            let action = Action {
                id: format!("{recipe_id}-step-{}", step_index + 1),
                kind: step.action_kind,
                target: Some(TargetRef {
                    window_id: matched.window_id.clone(),
                    app_name: active_app.to_owned(),
                    domain: step.domain.clone(),
                    control_id: Some(matched.id.clone()),
                    label: Some(matched.label.clone()),
                    bounds: Some(matched.bounds),
                    is_password_field: false,
                }),
                payload: step.payload.clone(),
                origin: Origin::Model,
                semantic_tags: tags,
            };
            return Ok((action, Some(matched.clone())));
        }

        // Non-control steps (e.g. KeyChord / Scroll) still bind to the verified active window.
        let mut tags = step.semantic_tags.clone();
        if !tags.iter().any(|t| t == "ax_recipe") {
            tags.push("ax_recipe".to_owned());
        }
        let action = Action {
            id: format!("{recipe_id}-step-{}", step_index + 1),
            kind: step.action_kind,
            target: Some(TargetRef {
                window_id: active_window_id.to_owned(),
                app_name: active_app.to_owned(),
                domain: step.domain.clone(),
                control_id: None,
                label: None,
                bounds: None,
                is_password_field: false,
            }),
            payload: step.payload.clone(),
            origin: Origin::Model,
            semantic_tags: tags,
        };
        Ok((action, None))
    }

    fn touch(&mut self, key: &RecipeKey) {
        self.lru.retain(|k| k != key);
        self.lru.push_back(key.clone());
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::Rect;

    use super::*;

    fn control(id: &str, role: ControlRole, label: &str) -> ControlNode {
        ControlNode {
            id: id.to_owned(),
            role,
            label: label.to_owned(),
            bounds: Rect {
                x: 40,
                y: 80,
                width: 110,
                height: 32,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: "win-notes".to_owned(),
        }
    }

    #[test]
    fn lru_eviction_and_drift_detection_work_cleanly() {
        let mut store = RecipeStore::new(2);
        let step = RecipeStep {
            action_kind: ActionKind::Click,
            control_role: Some(ControlRole::Button),
            control_label: Some("Save Draft".to_owned()),
            app_name: "Notes".to_owned(),
            domain: None,
            payload: None,
            semantic_tags: vec![],
            prefer_background: true,
        };

        let r1 = store
            .record_proven("Notes", "save my draft", vec![step.clone()], 1_000)
            .expect("r1");
        let _r2 = store
            .record_proven("Notes", "open archive", vec![step.clone()], 2_000)
            .expect("r2");
        // Touch r1 so r2 is LRU.
        assert!(store.lookup("Notes", "save my draft", 2_500).is_some());
        // Adding r3 evicts r2 ("open archive").
        let _r3 = store
            .record_proven("Notes", "export pdf", vec![step.clone()], 3_000)
            .expect("r3");
        assert_eq!(store.len(), 2);
        assert!(store.lookup("Notes", "open archive", 3_500).is_none());

        // Resolve succeeds when matching button exists.
        let live = vec![control("b1", ControlRole::Button, "Save Draft")];
        let (act, matched) = store
            .resolve_step(&step, &live, "win-notes", "Notes", &r1, 0)
            .expect("resolve");
        assert_eq!(act.kind, ActionKind::Click);
        assert!(matched.is_some());

        // Drift detected if button disappears or changes to negated label.
        let drifted = vec![control("b2", ControlRole::Button, "Do Not Save Draft")];
        let err = store
            .resolve_step(&step, &drifted, "win-notes", "Notes", &r1, 0)
            .unwrap_err();
        assert!(matches!(err, RecipeDriftError::ControlMissing { .. }));
    }
}
