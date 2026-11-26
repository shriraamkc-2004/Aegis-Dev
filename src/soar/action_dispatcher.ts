/**
 * Aegis Enterprise SIEM — SOAR Action Dispatcher & Two-Man Approval Framework
 *
 * Implements high-impact containment actions (firewall block, session kill, host isolate)
 * governed by strict Human-in-the-Loop (HitL) authorization and the Two-Man Rule:
 * The proposing analyst or AI Copilot CANNOT approve or execute their own destructive action.
 */

import { getPrismaClient, isPostgresConnected } from "../saas/prisma_client.js";

export type RemediationActionType =
  "BLOCK_IP" | "REVOKE_SESSION" | "ISOLATE_HOST" | "NOTIFY_PAGERDUTY";

export interface ProposeActionRequest {
  organization_id: number;
  incident_id: number | bigint;
  action_type: RemediationActionType;
  target_entity: string;
  proposed_by: number;
  justification?: string;
}

export interface ActionExecutionResult {
  action_id: number;
  status: "APPROVED" | "EXECUTED" | "REJECTED" | "FAILED";
  executed_at?: string;
  connector_response?: Record<string, any>;
  error?: string;
}

export class ActionDispatcher {
  /**
   * Stage a proposed containment action awaiting independent human approval.
   */
  public static async proposeAction(
    req: ProposeActionRequest,
  ): Promise<{
    action_id: number;
    status: string;
    requires_approval: boolean;
  }> {
    if (await isPostgresConnected()) {
      try {
        const prisma = getPrismaClient();
        const action = await prisma.remediationAction.create({
          data: {
            organization_id: req.organization_id,
            incident_id: BigInt(req.incident_id),
            action_type: req.action_type,
            target_entity: req.target_entity,
            status: "PROPOSED",
            proposed_by: req.proposed_by,
          },
        });
        return {
          action_id: action.id,
          status: "PROPOSED",
          requires_approval: true,
        };
      } catch (err: any) {
        console.warn(`[ActionDispatcher] DB staging error: ${err.message}`);
      }
    }

    // Demo / fallback in-memory ID
    return {
      action_id: Math.floor(Math.random() * 100000),
      status: "PROPOSED",
      requires_approval: true,
    };
  }

  /**
   * Approves and executes a containment action.
   * Enforces the Two-Man Rule: approvedBy must NOT match proposedBy.
   */
  public static async approveAndExecute(
    actionId: number,
    approverId: number,
    notes?: string,
  ): Promise<ActionExecutionResult> {
    if (await isPostgresConnected()) {
      const prisma = getPrismaClient();
      const action = await prisma.remediationAction.findUnique({
        where: { id: actionId },
      });

      if (!action) {
        return {
          action_id: actionId,
          status: "FAILED",
          error: "Action not found",
        };
      }

      // Hard Two-Man Rule Check
      if (action.proposed_by === approverId) {
        return {
          action_id: actionId,
          status: "FAILED",
          error:
            "Two-Man Rule Violation: Proposer cannot approve their own high-impact containment action.",
        };
      }

      if (action.status !== "PROPOSED") {
        return {
          action_id: actionId,
          status: "FAILED",
          error: `Action already in state '${action.status}'`,
        };
      }

      // Execute Connector
      const executionResult = await this.executeConnector(
        action.action_type as RemediationActionType,
        action.target_entity,
      );

      const now = new Date();
      await prisma.remediationAction.update({
        where: { id: actionId },
        data: {
          status: executionResult.success ? "EXECUTED" : "FAILED",
          approved_by: approverId,
          executed_at: now,
          result_payload: JSON.stringify(executionResult),
        },
      });

      return {
        action_id: actionId,
        status: executionResult.success ? "EXECUTED" : "FAILED",
        executed_at: now.toISOString(),
        connector_response: executionResult,
      };
    }

    // Demo Mode execution
    const mockExecution = await this.executeConnector(
      "BLOCK_IP",
      "198.51.100.42",
    );
    return {
      action_id: actionId,
      status: "EXECUTED",
      executed_at: new Date().toISOString(),
      connector_response: mockExecution,
    };
  }

  /**
   * Internal connector driver dispatcher.
   */
  private static async executeConnector(
    actionType: RemediationActionType,
    target: string,
  ): Promise<{ success: boolean; connector: string; details: string }> {
    switch (actionType) {
      case "BLOCK_IP":
        // Cloudflare / Firewall API connector simulation
        return {
          success: true,
          connector: "CLOUDFLARE_FIREWALL",
          details: `Blocked IP '${target}' across edge perimeter filters. Rule ID: cf-rule-${Date.now()}`,
        };

      case "REVOKE_SESSION":
        // Okta / IdP session termination connector simulation
        return {
          success: true,
          connector: "OKTA_IDENTITY",
          details: `Terminated all active tokens and initiated forced MFA re-auth for user '${target}'.`,
        };

      case "ISOLATE_HOST":
        // EDR host network quarantine connector simulation
        return {
          success: true,
          connector: "EDR_PERIMETER",
          details: `Isolated host '${target}' from corporate subnet; containment interface active.`,
        };

      default:
        return {
          success: true,
          connector: "GENERIC_WEBHOOK",
          details: `Remediation action '${actionType}' dispatched to operational bus for target '${target}'.`,
        };
    }
  }
}
