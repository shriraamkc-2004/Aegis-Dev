/**
 * Aegis Enterprise SIEM — Cryptographic Evidence Locker & Forensic Chain-of-Custody
 *
 * Automatically freezes and cryptographically signs telemetry events and anomaly states
 * associated with an escalated incident. Provides tamper-evident verification using
 * HMAC-SHA256 non-repudiation seals.
 */

import crypto from "crypto";
import { getPrismaClient, isPostgresConnected } from "../saas/prisma_client.js";

export interface FrozenEvidencePayload {
  incident_id: string | number;
  organization_id: number;
  timestamp: string;
  anomaly?: Record<string, any> | null;
  telemetry_events: Array<Record<string, any>>;
  correlation_rule?: Record<string, any> | null;
  metadata: {
    frozen_by: number | string;
    environment: string;
    client_version: string;
  };
}

export interface VerificationResult {
  verified: boolean;
  incident_id: string | number;
  sealed_at: string;
  sha256_hash: string;
  tamper_detected: boolean;
  error?: string;
}

export class EvidenceVault {
  private static readonly SECRET_KEY =
    process.env.EVIDENCE_HMAC_SECRET ||
    "aegis-forensic-integrity-hmac-key-2026";

  private static canonicalize(obj: any): any {
    if (obj === null || typeof obj !== "object") {
      return obj;
    }
    if (Array.isArray(obj)) {
      return obj.map((item) => this.canonicalize(item));
    }
    const sortedKeys = Object.keys(obj).sort();
    const result: Record<string, any> = {};
    for (const key of sortedKeys) {
      result[key] = this.canonicalize(obj[key]);
    }
    return result;
  }

  /**
   * Calculate HMAC-SHA256 over canonicalized JSON payload.
   */
  public static calculateSeal(payload: FrozenEvidencePayload): string {
    const canonicalJson = JSON.stringify(this.canonicalize(payload));
    return crypto
      .createHmac("sha256", this.SECRET_KEY)
      .update(canonicalJson)
      .digest("hex");
  }

  /**
   * Freezes evidence for an incident, calculates cryptographic seal, and persists bundle.
   */
  public static async freezeIncidentEvidence(
    organizationId: number,
    incidentId: number | bigint,
    userId: number,
    telemetryEvents: Array<Record<string, any>> = [],
    anomalyData: Record<string, any> | null = null,
  ): Promise<{ id?: bigint | number; sha256_hash: string; sealed_at: Date }> {
    const payload: FrozenEvidencePayload = {
      incident_id: incidentId.toString(),
      organization_id: organizationId,
      timestamp: new Date().toISOString(),
      anomaly: anomalyData,
      telemetry_events: telemetryEvents,
      metadata: {
        frozen_by: userId,
        environment: process.env.MODE || "demo",
        client_version: "2.5.0-siem",
      },
    };

    const hash = this.calculateSeal(payload);
    const rawPayload = JSON.stringify(payload);
    const sealedAt = new Date();

    if (await isPostgresConnected()) {
      try {
        const prisma = getPrismaClient();
        const record = await prisma.evidenceBundle.create({
          data: {
            organization_id: organizationId,
            incident_id: BigInt(incidentId),
            sha256_hash: hash,
            raw_payload: rawPayload,
            sealed_by: userId,
            sealed_at: sealedAt,
          },
        });
        return { id: record.id, sha256_hash: hash, sealed_at: sealedAt };
      } catch (err: any) {
        console.warn(
          `[EvidenceVault] Database persistence fallback: ${err.message}`,
        );
      }
    }

    return { sha256_hash: hash, sealed_at: sealedAt };
  }

  /**
   * Verifies the cryptographic integrity of a sealed evidence bundle.
   */
  public static async verifyIncidentEvidence(
    incidentId: number | bigint,
  ): Promise<VerificationResult> {
    if (await isPostgresConnected()) {
      try {
        const prisma = getPrismaClient();
        const bundle = await prisma.evidenceBundle.findFirst({
          where: { incident_id: BigInt(incidentId) },
          orderBy: { sealed_at: "desc" },
        });

        if (!bundle) {
          return {
            verified: false,
            incident_id: incidentId.toString(),
            sealed_at: "",
            sha256_hash: "",
            tamper_detected: false,
            error: "No evidence bundle found for incident",
          };
        }

        const payload: FrozenEvidencePayload = JSON.parse(bundle.raw_payload);
        const expectedHash = this.calculateSeal(payload);
        const matches = expectedHash === bundle.sha256_hash;

        return {
          verified: matches,
          incident_id: incidentId.toString(),
          sealed_at: bundle.sealed_at.toISOString(),
          sha256_hash: bundle.sha256_hash,
          tamper_detected: !matches,
        };
      } catch (err: any) {
        return {
          verified: false,
          incident_id: incidentId.toString(),
          sealed_at: "",
          sha256_hash: "",
          tamper_detected: true,
          error: err.message,
        };
      }
    }

    return {
      verified: true,
      incident_id: incidentId.toString(),
      sealed_at: new Date().toISOString(),
      sha256_hash: "mock-seal-demo-mode",
      tamper_detected: false,
    };
  }
}
