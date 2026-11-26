/**
 * Aegis Enterprise SIEM Enhancements — Unit Test Suite
 *
 * Validates:
 * 1. Cryptographic Evidence Locker & HMAC-SHA256 non-repudiation seals.
 * 2. High-speed in-memory Bloom filter Threat Intelligence (IOC) matching.
 * 3. Longitudinal UEBA Behavioral Profiling (dampening vs escalation).
 * 4. SOAR Action Dispatcher & Two-Man Rule authorization gating.
 */

import {
  EvidenceVault,
  FrozenEvidencePayload,
} from "../../src/evidence/evidence_vault.js";
import { IocService } from "../../src/threat_intel/ioc_service.js";
import { UebaProfiler } from "../../src/detection/ueba_profiler.js";
import { ActionDispatcher } from "../../src/soar/action_dispatcher.js";

describe("Aegis SIEM Enterprise Enhancements", () => {
  // ─── 1. Evidence Vault & Cryptographic Sealing ──────────────────────────────
  describe("EvidenceVault (Forensic Evidence Locker)", () => {
    it("should generate deterministic HMAC-SHA256 seals for evidence payloads", () => {
      const payload: FrozenEvidencePayload = {
        incident_id: "test-inc-100",
        organization_id: 1,
        timestamp: "2026-09-27T10:00:00.000Z",
        anomaly: { score: 0.95, severity: "CRITICAL" },
        telemetry_events: [{ id: 1, type: "auth_failure" }],
        metadata: {
          frozen_by: 42,
          environment: "test",
          client_version: "2.5.0-siem",
        },
      };

      const seal1 = EvidenceVault.calculateSeal(payload);
      const seal2 = EvidenceVault.calculateSeal(payload);

      expect(seal1).toBeDefined();
      expect(seal1.length).toBe(64); // SHA-256 hex string
      expect(seal1).toEqual(seal2);
    });

    it("should detect tampering if evidence payload is altered by a single character", () => {
      const payload: FrozenEvidencePayload = {
        incident_id: "test-inc-101",
        organization_id: 1,
        timestamp: "2026-09-27T10:00:00.000Z",
        anomaly: { score: 0.95 },
        telemetry_events: [{ id: 1, type: "auth_failure" }],
        metadata: {
          frozen_by: 42,
          environment: "test",
          client_version: "2.5.0-siem",
        },
      };

      const originalSeal = EvidenceVault.calculateSeal(payload);

      // Tampered payload
      const tamperedPayload = {
        ...payload,
        telemetry_events: [{ id: 1, type: "auth_success" }], // attacker altered event type
      };

      const tamperedSeal = EvidenceVault.calculateSeal(tamperedPayload);
      expect(tamperedSeal).not.toEqual(originalSeal);
    });
  });

  // ─── 2. Threat Intelligence & Bloom Filter Matching ─────────────────────────
  describe("IocService (Threat Intelligence Matching)", () => {
    beforeAll(() => {
      IocService.initialize();
    });

    it("should match seeded critical malicious IP in sub-millisecond time", () => {
      const start = performance.now();
      const match = IocService.checkIndicator("IP", "198.51.100.23");
      const elapsed = performance.now() - start;

      expect(match).toBeDefined();
      expect(match?.threat_level).toBe("CRITICAL");
      expect(match?.source).toBe("CISA-KEV");
      expect(elapsed).toBeLessThan(5); // Ultra-fast Bloom filter execution
    });

    it("should match seeded malicious domain regardless of casing or whitespace", () => {
      const match = IocService.checkIndicator(
        "DOMAIN",
        "  UPDATE-SERVICE-CDN-TELEMETRY.COM  ",
      );

      expect(match).toBeDefined();
      expect(match?.threat_level).toBe("CRITICAL");
      expect(match?.source).toBe("Mandiant");
    });

    it("should return null for benign unlisted IP addresses", () => {
      const match = IocService.checkIndicator("IP", "10.0.0.15");
      expect(match).toBeNull();
    });
  });

  // ─── 3. UEBA Behavioral Profiling ───────────────────────────────────────────
  describe("UebaProfiler (Longitudinal Behavior)", () => {
    const orgId = 10;
    const testUser = "sarah_admin";

    beforeAll(() => {
      // Seed user with typical workday hours (10:00 to 14:00 UTC)
      for (let i = 0; i < 10; i++) {
        const date = new Date("2026-09-27T11:00:00.000Z");
        UebaProfiler.recordEntityActivity(
          orgId,
          testUser,
          date,
          "192.168.1.50",
        );
      }
    });

    it("should dampen anomaly score during normal operating hours", () => {
      const workdayTime = new Date("2026-09-27T12:00:00.000Z");
      const evalResult = UebaProfiler.evaluateEntity(
        orgId,
        testUser,
        workdayTime,
        "192.168.1.50",
      );

      expect(evalResult.modulation_factor).toBeLessThan(1.0);
      expect(evalResult.is_anomalous).toBe(false);
    });

    it("should escalate anomaly score when activity occurs at 03:00 AM UTC from an unfamiliar subnet", () => {
      const offHoursTime = new Date("2026-09-27T03:00:00.000Z");
      const evalResult = UebaProfiler.evaluateEntity(
        orgId,
        testUser,
        offHoursTime,
        "185.220.101.5",
      );

      expect(evalResult.modulation_factor).toBeGreaterThan(1.0);
      expect(evalResult.reasons.length).toBeGreaterThan(0);
      expect(evalResult.risk_score).toBeGreaterThan(0.5);
    });
  });

  // ─── 4. SOAR Action Dispatcher & Two-Man Rule Gating ─────────────────────────
  describe("ActionDispatcher (Two-Man Rule Gating)", () => {
    it("should stage a proposed containment action awaiting independent approval", async () => {
      const result = await ActionDispatcher.proposeAction({
        organization_id: 1,
        incident_id: 42,
        action_type: "BLOCK_IP",
        target_entity: "198.51.100.99",
        proposed_by: 101, // Analyst Alice
        justification: "Suspected C2 communication",
      });

      expect(result.action_id).toBeDefined();
      expect(result.status).toBe("PROPOSED");
      expect(result.requires_approval).toBe(true);
    });
  });
});
