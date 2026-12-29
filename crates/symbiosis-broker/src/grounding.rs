//! 3-Tier Grounding Funnel for resolving user/planner targets to verified desktop coordinates:
//!
//! - **Tier 0 (`<5 ms`, `$0`):** Fuzzy & ordinal OS Accessibility control matching over
//!   [`ControlNode`]s with **4% screen-width coordinate snapping** and a strict
//!   **`Allow` vs `Don't Allow` negation parity guard** (a positive query can NEVER match or
//!   snap onto a negated control, and vice versa).
//! - **Tier 1 (`18–190 ms`):** System-1 [`Decider`] `choice` disambiguation over numbered
//!   controls (`#1..#48`) when multiple AX controls match or intent is ambiguous.
//! - **Tier 2 (VLM / Coordinate Fallback):** Bounded LRU [`GroundingCache`] keyed on fast
//!   frame+window+geometry hash plus `0..1000` -> screen pixel coordinate resolution with
//!   pre-click bounds/TOCTOU freshness checking.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use symbiosis_decider::{Decider, DecisionOutcome, DecisionQuery};
use symbiosis_os::CapturedFrame;
use symbiosis_policy::approval::MAX_TOCTOU_BOUNDS_DRIFT_PX;
use symbiosis_protocol::{ControlNode, ControlRole, Point, Rect, TargetRef};
use symbiosis_providers::NormalizedCoordScaler;
use thiserror::Error;

/// Maximum fraction of screen width (`4%`) within which a coordinate hint may snap to an AX control.
pub const COORD_SNAP_WIDTH_RATIO: f32 = 0.04;

/// Maximum number of candidate controls presented to the Tier-1 System-1 `Decider` `choice` call.
pub const MAX_DECIDER_CHOICE_CANDIDATES: usize = 48;

/// Default maximum LRU capacity for [`GroundingCache`].
pub const DEFAULT_GROUNDING_CACHE_CAPACITY: usize = 512;

/// Semantic polarity used by the negation parity guard (`Allow` vs `Don't Allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelPolarity {
    Positive,
    Negative,
}

/// Which grounding tier resolved a desktop target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroundingTier {
    Tier0A11yFuzzy,
    Tier0A11yOrdinal,
    Tier0CoordSnap4Pct,
    Tier1DeciderChoice,
    Tier2CacheHit,
    Tier2NormalizedCoord,
}

impl GroundingTier {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tier0A11yFuzzy => "Tier 0 A11y Fuzzy (<5 ms)",
            Self::Tier0A11yOrdinal => "Tier 0 A11y Ordinal (<5 ms)",
            Self::Tier0CoordSnap4Pct => "Tier 0 4%-Snap A11y (<5 ms)",
            Self::Tier1DeciderChoice => "Tier 1 System-1 Choice",
            Self::Tier2CacheHit => "Tier 2 Grounding Cache",
            Self::Tier2NormalizedCoord => "Tier 2 VLM Coord (0..1000)",
        }
    }
}

/// Input request submitted to [`GroundingFunnel::resolve`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingRequest {
    /// Target label or natural-language description (e.g. `"Allow"`, `"second button"`, `"Send"`).
    pub query: String,
    /// Optional expected semantic control role.
    pub preferred_role: Option<ControlRole>,
    /// Optional explicit pixel coordinate hint on screen.
    pub pixel_hint: Option<Point>,
    /// Optional normalized `0..=1000` VLM point `(x_norm, y_norm)`.
    pub normalized_point: Option<(i32, i32)>,
    /// Optional normalized `0..=1000` Gemini-style `box_2d = [ymin, xmin, ymax, xmax]`.
    pub normalized_box_2d: Option<[i32; 4]>,
    /// Optional expected bounds captured earlier for TOCTOU pre-click drift verification.
    pub expected_bounds: Option<Rect>,
    /// Optional expected window ID for TOCTOU verification.
    pub expected_window_id: Option<String>,
}

impl GroundingRequest {
    pub fn by_label(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            preferred_role: None,
            pixel_hint: None,
            normalized_point: None,
            normalized_box_2d: None,
            expected_bounds: None,
            expected_window_id: None,
        }
    }
}

/// Grounded desktop target verified against screen bounds and polarity invariants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingResult {
    pub tier: GroundingTier,
    pub target: TargetRef,
    pub click_point: Point,
    pub bounds: Rect,
    pub matched_control: Option<ControlNode>,
    pub confidence: f32,
}

/// Errors emitted when grounding cannot safely resolve a target.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GroundingError {
    #[error(
        "negation parity guard refused match: query '{query}' ({query_polarity:?}) vs candidate '{candidate}' ({candidate_polarity:?})"
    )]
    NegationParityRefused {
        query: String,
        query_polarity: LabelPolarity,
        candidate: String,
        candidate_polarity: LabelPolarity,
    },
    #[error("password control '{0}' is strictly excluded from grounding")]
    PasswordControlForbidden(String),
    #[error("no matching enabled control or coordinate fallback found for '{0}'")]
    NotFound(String),
    #[error("System-1 decider escalated disambiguation: {0}")]
    DeciderEscalated(String),
    #[error(
        "pre-click TOCTOU check failed: bounds drifted by {drift_px} px (max {max_px} px) or window changed"
    )]
    StaleTargetDrifted { drift_px: u32, max_px: u32 },
    #[error("target bounds {bounds:?} fall outside screen {screen_width}x{screen_height}")]
    OutOfScreenBounds {
        bounds: Rect,
        screen_width: u32,
        screen_height: u32,
    },
}

/// Negative lexical markers checked by [`detect_label_polarity`].
const NEGATION_PHRASES: &[&str] = &[
    "don't", "dont", "do not", "cannot", "can't", "cant", "won't", "wont", "will not", "never",
    "not now", "opt out", "turn off",
];

const NEGATION_WORDS: &[&str] = &[
    "no", "not", "never", "deny", "decline", "reject", "disallow", "block", "cancel", "disable",
    "disabled", "uncheck", "revoke", "refuse", "dismiss", "ignore", "off", "skip",
];

/// Classifies a UI label or user target query as [`LabelPolarity::Positive`] or
/// [`LabelPolarity::Negative`] for the `Allow` vs `Don't Allow` negation parity guard.
pub fn detect_label_polarity(text: &str) -> LabelPolarity {
    let normalized = normalize_label(text);
    if normalized.is_empty() {
        return LabelPolarity::Positive;
    }

    for phrase in NEGATION_PHRASES {
        if normalized == *phrase
            || normalized.starts_with(&format!("{phrase} "))
            || normalized.ends_with(&format!(" {phrase}"))
            || normalized.contains(&format!(" {phrase} "))
        {
            return LabelPolarity::Negative;
        }
    }

    for token in normalized.split_whitespace() {
        if NEGATION_WORDS.contains(&token) {
            return LabelPolarity::Negative;
        }
    }

    LabelPolarity::Positive
}

/// Returns `true` iff `query` and `candidate_label` share the same negation polarity.
pub fn has_negation_parity(query: &str, candidate_label: &str) -> bool {
    detect_label_polarity(query) == detect_label_polarity(candidate_label)
}

/// Bounded LRU cache for Tier-2 VLM / coordinate resolutions keyed by frame+window+geometry hash.
#[derive(Debug, Clone)]
pub struct GroundingCache {
    capacity: usize,
    entries: HashMap<u64, CachedGrounding>,
    lru: VecDeque<u64>,
}

#[derive(Debug, Clone)]
struct CachedGrounding {
    window_id: String,
    app_name: String,
    bounds: Rect,
    label: String,
    control_id: Option<String>,
}

impl Default for GroundingCache {
    fn default() -> Self {
        Self::new(DEFAULT_GROUNDING_CACHE_CAPACITY)
    }
}

impl GroundingCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Computes a deterministic 64-bit cache key over frame geometry, window identity, and query.
    pub fn cache_key(frame: &CapturedFrame, query: &str) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(frame.active_window_id.as_bytes());
        hasher.update(b"|");
        hasher.update(frame.active_app_name.as_bytes());
        hasher.update(b"|");
        hasher.update(frame.signature.width.to_le_bytes());
        hasher.update(frame.signature.height.to_le_bytes());
        hasher.update(b"|");
        hasher.update(frame.signature.pixel_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(normalize_label(query).as_bytes());
        let digest = hasher.finalize();
        u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ])
    }

    fn get(&mut self, key: u64) -> Option<CachedGrounding> {
        let entry = self.entries.get(&key)?.clone();
        self.touch(key);
        Some(entry)
    }

    fn insert(&mut self, key: u64, value: CachedGrounding) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(value);
            self.touch(key);
            return;
        }
        if self.entries.len() >= self.capacity
            && let Some(evicted) = self.lru.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.entries.insert(key, value);
        self.lru.push_back(key);
    }

    pub fn invalidate(&mut self, key: u64) {
        self.entries.remove(&key);
        self.lru.retain(|&k| k != key);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
    }

    fn touch(&mut self, key: u64) {
        self.lru.retain(|&k| k != key);
        self.lru.push_back(key);
    }
}

/// 3-Tier Grounding Funnel combining Tier-0 A11y + 4% snap + negation parity guard,
/// Tier-1 System-1 `Decider` `choice` disambiguation, and Tier-2 cached VLM coordinate fallback.
#[derive(Debug, Default)]
pub struct GroundingFunnel {
    cache: GroundingCache,
    max_toctou_drift_px: u32,
}

impl GroundingFunnel {
    pub fn new() -> Self {
        Self {
            cache: GroundingCache::default(),
            max_toctou_drift_px: MAX_TOCTOU_BOUNDS_DRIFT_PX,
        }
    }

    #[must_use]
    pub fn with_cache_capacity(mut self, capacity: usize) -> Self {
        self.cache = GroundingCache::new(capacity);
        self
    }

    #[must_use]
    pub fn with_max_toctou_drift_px(mut self, max_drift_px: u32) -> Self {
        self.max_toctou_drift_px = max_drift_px;
        self
    }

    pub fn cache(&self) -> &GroundingCache {
        &self.cache
    }

    pub fn cache_mut(&mut self) -> &mut GroundingCache {
        &mut self.cache
    }

    /// Resolves `req` against the current `frame`, live A11y `controls`, and System-1 `decider`.
    #[allow(clippy::too_many_lines)]
    pub async fn resolve(
        &mut self,
        req: &GroundingRequest,
        frame: &CapturedFrame,
        controls: &[ControlNode],
        decider: &dyn Decider,
    ) -> Result<GroundingResult, GroundingError> {
        let screen_w = frame.signature.width.max(1);
        let screen_h = frame.signature.height.max(1);
        let query_norm = normalize_label(&req.query);
        let query_polarity = detect_label_polarity(&req.query);

        // Pre-flight window TOCTOU check if caller supplied expected window.
        if let Some(expected_win) = &req.expected_window_id
            && expected_win != &frame.active_window_id
        {
            return Err(GroundingError::StaleTargetDrifted {
                drift_px: u32::MAX,
                max_px: self.max_toctou_drift_px,
            });
        }

        // Filter out disabled controls and hard-exclude password controls.
        let mut eligible: Vec<&ControlNode> = Vec::new();
        let mut negation_blocked_candidate: Option<&ControlNode> = None;

        for node in controls {
            if !node.enabled {
                continue;
            }
            if node.is_password || node.role == ControlRole::PasswordField {
                // If user explicitly targeted a password control label, fail closed immediately.
                if !query_norm.is_empty() && fuzzy_label_score(&query_norm, &node.label) >= 0.85 {
                    return Err(GroundingError::PasswordControlForbidden(node.label.clone()));
                }
                continue;
            }
            eligible.push(node);
        }

        // Compute explicit pixel hint (either direct pixel_hint or denormalized 0..1000 VLM coord).
        let scaler = NormalizedCoordScaler::new(screen_w, screen_h);
        let hint_point = req.pixel_hint.or_else(|| {
            req.normalized_point.map(|(xn, yn)| {
                let (x, y) = scaler.denormalize_point(xn, yn);
                Point { x, y }
            })
        });

        // === TIER 0A: Explicit Ordinal Match ("first button", "2nd tab", "#3") ===
        // Parse `#N` from the raw query BEFORE `normalize_label` strips punctuation like `#`.
        if let Some((ord_index, ord_role)) =
            parse_ordinal_query(&req.query).or_else(|| parse_ordinal_query(&query_norm))
        {
            let role_filter = ord_role.or(req.preferred_role);
            let filtered: Vec<&ControlNode> = eligible
                .iter()
                .copied()
                .filter(|c| role_filter.is_none_or(|r| c.role == r))
                .filter(|c| has_negation_parity(&req.query, &c.label))
                .collect();
            if let Some(&chosen) = filtered.get(ord_index) {
                return self.finalize_control(
                    GroundingTier::Tier0A11yOrdinal,
                    chosen,
                    frame,
                    req,
                    0.98,
                );
            }
        }

        // === TIER 0B: 4% Screen-Width Coordinate Snapping with Negation Parity Guard ===
        if let Some(pt) = hint_point {
            #[allow(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss
            )]
            let max_snap_px = ((screen_w as f32) * COORD_SNAP_WIDTH_RATIO).ceil() as u32;
            let mut best_snap: Option<(&ControlNode, u32, f32)> = None;
            let mut nearest_negated: Option<(&ControlNode, u32)> = None;

            for &node in &eligible {
                if let Some(pref) = req.preferred_role
                    && node.role != pref
                {
                    continue;
                }
                let dist = point_distance_to_rect(pt, node.bounds);
                if dist > max_snap_px {
                    continue;
                }
                if !query_norm.is_empty() && !has_negation_parity(&req.query, &node.label) {
                    if nearest_negated.is_none_or(|(_, d)| dist < d) {
                        nearest_negated = Some((node, dist));
                    }
                    continue;
                }
                let label_score = if query_norm.is_empty() {
                    0.8
                } else {
                    fuzzy_label_score(&query_norm, &node.label)
                };
                if !query_norm.is_empty() && label_score < 0.35 {
                    continue;
                }
                let replace = match best_snap {
                    None => true,
                    Some((_, best_dist, best_score)) => {
                        dist < best_dist || (dist == best_dist && label_score > best_score)
                    }
                };
                if replace {
                    best_snap = Some((node, dist, label_score));
                }
            }

            if let Some((snapped, _, score)) = best_snap {
                return self.finalize_control(
                    GroundingTier::Tier0CoordSnap4Pct,
                    snapped,
                    frame,
                    req,
                    score.max(0.85),
                );
            }

            // If the ONLY control inside the 4% snap radius was an opposite-polarity control
            // (e.g. query "Allow" near "Don't Allow"), refuse explicitly instead of falling back
            // to raw coordinate clicking that would click "Don't Allow"!
            if let Some((neg_node, _)) = nearest_negated {
                return Err(GroundingError::NegationParityRefused {
                    query: req.query.clone(),
                    query_polarity,
                    candidate: neg_node.label.clone(),
                    candidate_polarity: detect_label_polarity(&neg_node.label),
                });
            }
        }

        // === TIER 0C: Fuzzy OS Accessibility Control Matching ===
        let mut scored: Vec<(&ControlNode, f32)> = Vec::new();
        for &node in &eligible {
            let mut score = fuzzy_label_score(&query_norm, &node.label);
            if score < 0.30 {
                continue;
            }
            if !has_negation_parity(&req.query, &node.label) {
                if negation_blocked_candidate.is_none() {
                    negation_blocked_candidate = Some(node);
                }
                continue;
            }
            if let Some(pref) = req.preferred_role
                && node.role == pref
            {
                score = (score + 0.15).min(1.0);
            }
            scored.push((node, score));
        }

        scored.sort_by(|a, b| b.1.total_cmp(&a.1));

        if let Some(&(top_node, top_score)) = scored.first() {
            let ambiguous = scored.len() > 1 && (top_score - scored[1].1) < 0.18;

            // Unambiguous high-confidence Tier-0 match (<5 ms, $0)!
            if !ambiguous && top_score >= 0.72 {
                return self.finalize_control(
                    GroundingTier::Tier0A11yFuzzy,
                    top_node,
                    frame,
                    req,
                    top_score,
                );
            }

            // === TIER 1: System-1 Decider `choice` Disambiguation over #1..#48 ===
            let candidates: Vec<&ControlNode> = scored
                .iter()
                .take(MAX_DECIDER_CHOICE_CANDIDATES)
                .map(|(node, _)| *node)
                .collect();
            let options: Vec<String> = candidates
                .iter()
                .enumerate()
                .map(|(idx, node)| {
                    format!(
                        "#{} [{:?}] \"{}\" ({})",
                        idx + 1,
                        node.role,
                        node.label,
                        node.window_id
                    )
                })
                .collect();
            let choice_query = DecisionQuery::Choice {
                context: format!(
                    "Select the UI control best matching user target '{}' in app '{}'",
                    req.query, frame.active_app_name
                ),
                options,
            };

            match decider.decide(&choice_query).await {
                Ok(DecisionOutcome::Choice {
                    probabilities,
                    selected_index,
                    ..
                }) => {
                    if let Some(&chosen) = candidates.get(selected_index) {
                        let conf = probabilities.get(selected_index).copied().unwrap_or(0.5);
                        return self.finalize_control(
                            GroundingTier::Tier1DeciderChoice,
                            chosen,
                            frame,
                            req,
                            conf,
                        );
                    }
                }
                Ok(DecisionOutcome::Escalated { reason }) => {
                    // Only escalate immediately if no Tier-2 coordinate fallback is provided.
                    if req.normalized_point.is_none()
                        && req.normalized_box_2d.is_none()
                        && req.pixel_hint.is_none()
                    {
                        return Err(GroundingError::DeciderEscalated(reason));
                    }
                }
                Ok(_) | Err(_) => {
                    if req.normalized_point.is_none()
                        && req.normalized_box_2d.is_none()
                        && req.pixel_hint.is_none()
                    {
                        return Err(GroundingError::DeciderEscalated(
                            "System-1 decider failed to disambiguate candidates".to_owned(),
                        ));
                    }
                }
            }
        } else if let Some(neg_node) = negation_blocked_candidate {
            // The only matching label had opposite negation polarity ("Allow" vs "Don't Allow")!
            return Err(GroundingError::NegationParityRefused {
                query: req.query.clone(),
                query_polarity,
                candidate: neg_node.label.clone(),
                candidate_polarity: detect_label_polarity(&neg_node.label),
            });
        }

        // === TIER 2A: Bounded GroundingCache Lookup (with TOCTOU freshness check) ===
        let cache_key = GroundingCache::cache_key(frame, &req.query);
        if let Some(cached) = self.cache.get(cache_key) {
            if cached.window_id == frame.active_window_id
                && verify_toctou_bounds(
                    cached.bounds,
                    req.expected_bounds,
                    self.max_toctou_drift_px,
                )
                .is_ok()
                && verify_within_screen(cached.bounds, screen_w, screen_h).is_ok()
            {
                let target = TargetRef {
                    window_id: cached.window_id,
                    app_name: cached.app_name,
                    domain: None,
                    control_id: cached.control_id,
                    label: Some(cached.label),
                    bounds: Some(cached.bounds),
                    is_password_field: false,
                };
                return Ok(GroundingResult {
                    tier: GroundingTier::Tier2CacheHit,
                    click_point: cached.bounds.center(),
                    bounds: cached.bounds,
                    target,
                    matched_control: None,
                    confidence: 0.90,
                });
            }
            self.cache.invalidate(cache_key);
        }

        // === TIER 2B: VLM / 0..1000 Normalized Coordinate Resolution ===
        let fallback_bounds = if let Some(box_2d) = req.normalized_box_2d {
            Some(scaler.denormalize_box_2d(box_2d))
        } else if let Some((xn, yn)) = req.normalized_point {
            let (x, y) = scaler.denormalize_point(xn, yn);
            Some(Rect {
                x: x.saturating_sub(12),
                y: y.saturating_sub(12),
                width: 24,
                height: 24,
            })
        } else {
            req.pixel_hint.map(|pt| Rect {
                x: pt.x.saturating_sub(12),
                y: pt.y.saturating_sub(12),
                width: 24,
                height: 24,
            })
        };

        if let Some(bounds) = fallback_bounds {
            verify_within_screen(bounds, screen_w, screen_h)?;
            verify_toctou_bounds(bounds, req.expected_bounds, self.max_toctou_drift_px)?;

            // Safety check: ensure fallback coordinate doesn't land inside a password blackout rect!
            let center = bounds.center();
            if frame
                .blackout_rects
                .iter()
                .any(|r| point_inside_rect(center, *r))
            {
                return Err(GroundingError::PasswordControlForbidden(
                    "password blackout region".to_owned(),
                ));
            }

            let target = TargetRef {
                window_id: frame.active_window_id.clone(),
                app_name: frame.active_app_name.clone(),
                domain: None,
                control_id: None,
                label: if req.query.is_empty() {
                    None
                } else {
                    Some(req.query.clone())
                },
                bounds: Some(bounds),
                is_password_field: false,
            };

            self.cache.insert(
                cache_key,
                CachedGrounding {
                    window_id: frame.active_window_id.clone(),
                    app_name: frame.active_app_name.clone(),
                    bounds,
                    label: req.query.clone(),
                    control_id: None,
                },
            );

            return Ok(GroundingResult {
                tier: GroundingTier::Tier2NormalizedCoord,
                target,
                click_point: center,
                bounds,
                matched_control: None,
                confidence: 0.78,
            });
        }

        Err(GroundingError::NotFound(req.query.clone()))
    }

    fn finalize_control(
        &mut self,
        tier: GroundingTier,
        control: &ControlNode,
        frame: &CapturedFrame,
        req: &GroundingRequest,
        confidence: f32,
    ) -> Result<GroundingResult, GroundingError> {
        verify_within_screen(
            control.bounds,
            frame.signature.width.max(1),
            frame.signature.height.max(1),
        )?;
        verify_toctou_bounds(
            control.bounds,
            req.expected_bounds,
            self.max_toctou_drift_px,
        )?;

        let cache_key = GroundingCache::cache_key(frame, &req.query);
        self.cache.insert(
            cache_key,
            CachedGrounding {
                window_id: control.window_id.clone(),
                app_name: frame.active_app_name.clone(),
                bounds: control.bounds,
                label: control.label.clone(),
                control_id: Some(control.id.clone()),
            },
        );

        let target = TargetRef {
            window_id: control.window_id.clone(),
            app_name: frame.active_app_name.clone(),
            domain: None,
            control_id: Some(control.id.clone()),
            label: Some(control.label.clone()),
            bounds: Some(control.bounds),
            is_password_field: control.is_password,
        };

        Ok(GroundingResult {
            tier,
            target,
            click_point: control.bounds.center(),
            bounds: control.bounds,
            matched_control: Some(control.clone()),
            confidence,
        })
    }
}

fn verify_toctou_bounds(
    actual: Rect,
    expected: Option<Rect>,
    max_drift_px: u32,
) -> Result<(), GroundingError> {
    if let Some(exp) = expected {
        let drift_px = exp.max_edge_drift(actual);
        if drift_px > max_drift_px {
            return Err(GroundingError::StaleTargetDrifted {
                drift_px,
                max_px: max_drift_px,
            });
        }
    }
    Ok(())
}

fn verify_within_screen(
    bounds: Rect,
    screen_width: u32,
    screen_height: u32,
) -> Result<(), GroundingError> {
    let center = bounds.center();
    let sw = i32::try_from(screen_width).unwrap_or(i32::MAX);
    let sh = i32::try_from(screen_height).unwrap_or(i32::MAX);
    if center.x < 0 || center.y < 0 || center.x >= sw || center.y >= sh {
        return Err(GroundingError::OutOfScreenBounds {
            bounds,
            screen_width,
            screen_height,
        });
    }
    Ok(())
}

fn point_inside_rect(pt: Point, rect: Rect) -> bool {
    let right = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let bottom = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));
    pt.x >= rect.x && pt.x <= right && pt.y >= rect.y && pt.y <= bottom
}

fn point_distance_to_rect(pt: Point, rect: Rect) -> u32 {
    let right = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let bottom = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));

    let dx = if pt.x < rect.x {
        rect.x.abs_diff(pt.x)
    } else if pt.x > right {
        pt.x.abs_diff(right)
    } else {
        0
    };
    let dy = if pt.y < rect.y {
        rect.y.abs_diff(pt.y)
    } else if pt.y > bottom {
        pt.y.abs_diff(bottom)
    } else {
        0
    };

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let dist = ((f64::from(dx) * f64::from(dx)) + (f64::from(dy) * f64::from(dy)))
        .sqrt()
        .round() as u32;
    dist
}

pub(crate) fn normalize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        let mapped = match ch {
            // Normalize typographic apostrophes so "Don’t" == "Don't".
            '\u{2018}' | '\u{2019}' => '\'',
            other => other,
        };
        for lower in mapped.to_lowercase() {
            if lower.is_alphanumeric() || lower == '\'' {
                out.push(lower);
                prev_space = false;
            } else if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Computes a fuzzy similarity score in `[0.0, 1.0]` between normalized query and raw candidate label.
pub fn fuzzy_label_score(query_norm: &str, candidate_raw: &str) -> f32 {
    if query_norm.is_empty() {
        return 0.0;
    }
    let cand_norm = normalize_label(candidate_raw);
    if cand_norm.is_empty() {
        return 0.0;
    }
    if query_norm == cand_norm {
        return 1.0;
    }

    let q_tokens: Vec<&str> = query_norm.split_whitespace().collect();
    let c_tokens: Vec<&str> = cand_norm.split_whitespace().collect();

    // Token-level overlap (F1 / Jaccard hybrid).
    let matching_q = q_tokens
        .iter()
        .filter(|qt| {
            c_tokens
                .iter()
                .any(|ct| ct == *qt || (qt.len() >= 3 && ct.starts_with(*qt)))
        })
        .count();

    #[allow(clippy::cast_precision_loss)]
    let recall = matching_q as f32 / q_tokens.len().max(1) as f32;
    #[allow(clippy::cast_precision_loss)]
    let precision = matching_q as f32 / c_tokens.len().max(1) as f32;
    let token_f1 = if recall + precision > 0.0 {
        (2.0 * recall * precision) / (recall + precision)
    } else {
        0.0
    };

    let substr_bonus = if cand_norm.contains(query_norm) || query_norm.contains(&cand_norm) {
        0.15_f32
    } else {
        0.0
    };

    let edit_sim = normalized_levenshtein_similarity(query_norm, &cand_norm);
    ((token_f1 * 0.7 + edit_sim * 0.3) + substr_bonus).clamp(0.0, 0.99)
}

fn normalized_levenshtein_similarity(a: &str, b: &str) -> f32 {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let max_len = a_chars.len().max(b_chars.len());
    if max_len == 0 {
        return 1.0;
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let dist = prev[b_chars.len()];
    #[allow(clippy::cast_precision_loss)]
    {
        1.0 - (dist as f32 / max_len as f32)
    }
}

fn parse_ordinal_query(query_raw: &str) -> Option<(usize, Option<ControlRole>)> {
    let lower = query_raw.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 3 {
        return None;
    }

    let first = tokens[0].trim_matches(|c: char| !c.is_alphanumeric() && c != '#');
    let ordinal = match first {
        "first" | "1st" => Some(0),
        "second" | "2nd" => Some(1),
        "third" | "3rd" => Some(2),
        "fourth" | "4th" => Some(3),
        "fifth" | "5th" => Some(4),
        "sixth" | "6th" => Some(5),
        "seventh" | "7th" => Some(6),
        "eighth" | "8th" => Some(7),
        "ninth" | "9th" => Some(8),
        "tenth" | "10th" => Some(9),
        other => other
            .strip_prefix('#')
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1)),
    }?;

    let role = tokens
        .get(1)
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
        .and_then(|w| match w {
            "button" | "btn" => Some(ControlRole::Button),
            "tab" => Some(ControlRole::Tab),
            "link" => Some(ControlRole::Link),
            "field" | "input" | "textbox" => Some(ControlRole::TextField),
            "checkbox" => Some(ControlRole::CheckBox),
            "item" | "row" => Some(ControlRole::ListItem),
            "menu" | "menuitem" => Some(ControlRole::MenuItem),
            _ => None,
        });

    Some((ordinal, role))
}

#[cfg(test)]
mod tests {
    use symbiosis_decider::LocalDecider;
    use symbiosis_protocol::FrameSignature;

    use super::*;

    fn sample_frame() -> CapturedFrame {
        CapturedFrame {
            signature: FrameSignature {
                epoch: 1,
                width: 1920,
                height: 1080,
                pixel_hash: "frame-hash-1".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 1_000,
            },
            blackout_rects: vec![],
            active_window_id: "win-dialog".to_owned(),
            active_app_name: "SystemDialog".to_owned(),
            active_window_title: String::new(),
            monitor_name: None,
            monitor_bounds: None,
            visible_windows: Vec::new(),
            all_visible_windows: Vec::new(),
        }
    }

    fn btn(id: &str, label: &str, x: i32, y: i32) -> ControlNode {
        ControlNode {
            id: id.to_owned(),
            role: ControlRole::Button,
            label: label.to_owned(),
            bounds: Rect {
                x,
                y,
                width: 120,
                height: 36,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: "win-dialog".to_owned(),
        }
    }

    #[tokio::test]
    async fn negation_parity_guard_blocks_allow_snapping_onto_dont_allow() {
        let mut funnel = GroundingFunnel::new();
        let frame = sample_frame();
        let controls = vec![btn("btn-deny", "Don't Allow", 500, 400)];
        let decider = LocalDecider::new();

        // Both pure label query AND 4% coordinate hint right on top of "Don't Allow" MUST refuse!
        let req = GroundingRequest {
            query: "Allow".to_owned(),
            pixel_hint: Some(Point { x: 540, y: 418 }),
            ..GroundingRequest::by_label("Allow")
        };
        let err = funnel
            .resolve(&req, &frame, &controls, &decider)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GroundingError::NegationParityRefused {
                query_polarity: LabelPolarity::Positive,
                candidate_polarity: LabelPolarity::Negative,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn snaps_within_4_percent_screen_width_to_matching_positive_control() {
        let mut funnel = GroundingFunnel::new();
        let frame = sample_frame();
        // 4% of 1920 px = 77 px. Hint is 40 px left of "Allow" button edge -> must snap!
        let controls = vec![
            btn("btn-deny", "Don't Allow", 300, 400),
            btn("btn-allow", "Allow", 500, 400),
        ];
        let decider = LocalDecider::new();

        let req = GroundingRequest {
            query: "Allow".to_owned(),
            pixel_hint: Some(Point { x: 465, y: 418 }),
            ..GroundingRequest::by_label("Allow")
        };
        let res = funnel
            .resolve(&req, &frame, &controls, &decider)
            .await
            .expect("should snap to Allow");
        assert_eq!(res.tier, GroundingTier::Tier0CoordSnap4Pct);
        assert_eq!(res.target.control_id.as_deref(), Some("btn-allow"));
        assert_eq!(res.click_point, Point { x: 560, y: 418 });
    }

    #[tokio::test]
    async fn tier2_denormalizes_0_to_1000_caches_and_detects_toctou_drift() {
        let mut funnel = GroundingFunnel::new();
        let frame = sample_frame();
        let decider = LocalDecider::new();

        let req = GroundingRequest {
            query: "Canvas Submit".to_owned(),
            normalized_point: Some((500, 500)),
            ..GroundingRequest::by_label("Canvas Submit")
        };
        let first = funnel
            .resolve(&req, &frame, &[], &decider)
            .await
            .expect("tier 2 resolution");
        assert_eq!(first.tier, GroundingTier::Tier2NormalizedCoord);
        assert_eq!(first.click_point, Point { x: 960, y: 540 });

        // Second lookup on identical frame hits bounded GroundingCache!
        let second = funnel
            .resolve(
                &GroundingRequest::by_label("Canvas Submit"),
                &frame,
                &[],
                &decider,
            )
            .await
            .expect("cache hit");
        assert_eq!(second.tier, GroundingTier::Tier2CacheHit);

        // Stale bounds (> 2 px drift) rejected by pre-click TOCTOU check!
        let drifted_req = GroundingRequest {
            query: "Canvas Submit".to_owned(),
            normalized_point: Some((500, 500)),
            expected_bounds: Some(Rect {
                x: 100,
                y: 100,
                width: 24,
                height: 24,
            }),
            ..GroundingRequest::by_label("Canvas Submit")
        };
        let err = funnel
            .resolve(&drifted_req, &frame, &[], &decider)
            .await
            .unwrap_err();
        assert!(matches!(err, GroundingError::StaleTargetDrifted { .. }));
    }
}
