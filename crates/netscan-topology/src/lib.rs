//! Topology uses nodes and evidence-qualified edges; unknown physical links are omitted.
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub online: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub evidence: String,
    pub confidence: f32,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Topology {
    pub nodes: Vec<Node>,
    pub confirmed_edges: Vec<Edge>,
    pub inferred_edges: Vec<Edge>,
}
