/**
 * Aegis Enterprise Infrastructure Correlation — Relationship Semantics
 * Defines directional causal dependencies, edge weights, and traversal rules
 * across the infrastructure topology graph.
 */

import type { RelationshipType } from "../types.js";

export type CausalDirection =
  "UPSTREAM" | "DOWNSTREAM" | "BIDIRECTIONAL" | "NON_CAUSAL";

export interface SemanticRule {
  relationship_type: RelationshipType | string;
  causal_direction: CausalDirection;
  weight: number; // 0.0 to 1.0 (strength of causal coupling)
  is_dependency: boolean; // whether failure propagates along this edge
  description: string;
}

export const RELATIONSHIP_SEMANTICS: Record<string, SemanticRule> = {
  UPLINK_TO: {
    relationship_type: "UPLINK_TO",
    causal_direction: "UPSTREAM",
    weight: 0.95,
    is_dependency: true,
    description:
      "Source connects upstream to target. Target failure impacts source.",
  },
  DOWNLINK_TO: {
    relationship_type: "DOWNLINK_TO",
    causal_direction: "DOWNSTREAM",
    weight: 0.95,
    is_dependency: true,
    description:
      "Source feeds downstream to target. Source failure impacts target.",
  },
  DEPENDS_ON: {
    relationship_type: "DEPENDS_ON",
    causal_direction: "UPSTREAM",
    weight: 1.0,
    is_dependency: true,
    description:
      "Source has direct operational dependency on target. Target failure directly impairs source.",
  },
  HOSTED_ON: {
    relationship_type: "HOSTED_ON",
    causal_direction: "UPSTREAM",
    weight: 1.0,
    is_dependency: true,
    description:
      "Source (VM/Container/App) runs on target (Hypervisor/Server). Target failure halts source.",
  },
  POWERED_BY: {
    relationship_type: "POWERED_BY",
    causal_direction: "UPSTREAM",
    weight: 1.0,
    is_dependency: true,
    description:
      "Source receives electric power from target (UPS/PDU). Power loss directly terminates source.",
  },
  SERVES: {
    relationship_type: "SERVES",
    causal_direction: "DOWNSTREAM",
    weight: 0.85,
    is_dependency: true,
    description:
      "Source provides essential service to target. Source outage degrades target.",
  },
  PROTECTS: {
    relationship_type: "PROTECTS",
    causal_direction: "DOWNSTREAM",
    weight: 0.8,
    is_dependency: true,
    description: "Source (Firewall/IPS) mediates traffic for target.",
  },
  CONNECTS_TO: {
    relationship_type: "CONNECTS_TO",
    causal_direction: "UPSTREAM",
    weight: 0.7,
    is_dependency: true,
    description: "Source connects upstream to target network device or host.",
  },
  MEMBER_OF: {
    relationship_type: "MEMBER_OF",
    causal_direction: "UPSTREAM",
    weight: 0.5,
    is_dependency: false,
    description:
      "Source belongs to target cluster or group. May not cause single-point-of-failure.",
  },
  LOCATED_IN: {
    relationship_type: "LOCATED_IN",
    causal_direction: "NON_CAUSAL",
    weight: 0.1,
    is_dependency: false,
    description:
      "Spatial containment. Used for geographic and building impact aggregation.",
  },
  MANAGED_BY: {
    relationship_type: "MANAGED_BY",
    causal_direction: "NON_CAUSAL",
    weight: 0.2,
    is_dependency: false,
    description:
      "Administrative management link. Control-plane outage does not immediately halt data-plane.",
  },
};

export class RelationshipSemantics {
  /**
   * Determine if an edge represents a causal dependency where failure can propagate.
   */
  static isCausalDependency(relationshipType: string): boolean {
    const norm = (relationshipType || "").toUpperCase().trim();
    const rule = RELATIONSHIP_SEMANTICS[norm];
    return rule ? rule.is_dependency : true; // Default to true for conservative fail-safe traversal
  }

  /**
   * Given an edge (source -> target with relationshipType), returns:
   * - upstreamAssetId: The provider/parent asset whose failure causes downstream impacts
   * - downstreamAssetId: The dependent asset affected by upstream failure
   */
  static getDependencyEndpoints(
    sourceId: number,
    targetId: number,
    relationshipType: string,
  ): { upstreamId: number; downstreamId: number; weight: number } {
    const norm = (relationshipType || "").toUpperCase().trim();
    const rule = RELATIONSHIP_SEMANTICS[norm];

    if (!rule) {
      // Default: source -> target is downstream direction
      return { upstreamId: sourceId, downstreamId: targetId, weight: 0.75 };
    }

    if (rule.causal_direction === "UPSTREAM") {
      // e.g. A UPLINK_TO B, A DEPENDS_ON B -> B is UPSTREAM, A is DOWNSTREAM
      return {
        upstreamId: targetId,
        downstreamId: sourceId,
        weight: rule.weight,
      };
    } else {
      // e.g. A DOWNLINK_TO B, A SERVES B -> A is UPSTREAM, B is DOWNSTREAM
      return {
        upstreamId: sourceId,
        downstreamId: targetId,
        weight: rule.weight,
      };
    }
  }

  /**
   * Get edge weight for graph scoring algorithms
   */
  static getEdgeWeight(relationshipType: string): number {
    const norm = (relationshipType || "").toUpperCase().trim();
    const rule = RELATIONSHIP_SEMANTICS[norm];
    return rule ? rule.weight : 0.7;
  }
}
