/**
 * Phase 6 Test Suite: Physical Security, CCTV & OT Cross-Domain Incident Correlation
 */

import { PhysicalOTCorrelator } from "../../src/industrial/correlator.js";
import { IndustrialDemoScenarios } from "../../src/industrial/demo_scenarios.js";
import { PhysicalSecurityService } from "../../src/physical_security/service.js";
import { OTScadaService } from "../../src/ot_scada/service.js";
import { IncidentOperationsService } from "../../src/operations/incident_operations_service.js";

describe("Phase 6: Cross-Domain Incident Correlation & Demo Scenarios", () => {
  beforeEach(() => {
    PhysicalOTCorrelator.getInstance().reset();
  });

  describe("Network Switch → CCTV Outage Cascade Correlation (Item 19 & 39)", () => {
    it("should correlate Access Switch outage affecting 35 cameras into ONE operational incident", async () => {
      const correlator = PhysicalOTCorrelator.getInstance();
      const result = await correlator.correlateSwitchToCCTVOutage(
        1,
        101,
        "Access-SW-07",
      );

      expect(result.correlation_type).toBe("SWITCH_TO_CCTV");
      expect(result.root_cause_asset_id).toBe(101);
      expect(result.root_cause_asset_name).toBe("Access-SW-07");
      expect(result.affected_assets.length).toBe(36); // Switch + 35 cameras

      // Incident properties
      const inc = result.incident;
      expect(inc.priority).toBe("P1");
      expect(inc.severity).toBe("CRITICAL");
      expect(inc.source_type).toBe("NETWORK");
      expect(inc.root_cause).toBe("Access-SW-07");
      expect(inc.root_cause_confidence).toBeGreaterThanOrEqual(0.9);
      expect(inc.affected_asset_count).toBe(36);
      expect(inc.affected_asset_ids).toContain(101);
      expect(inc.affected_asset_ids.length).toBe(36);

      // Impact Classification (Item 41)
      expect(result.impact_classification.it_impact).toContain(
        "Access-SW-07 offline",
      );
      expect(result.impact_classification.physical_security_impact).toContain(
        "35 camera video streams unavailable",
      );

      // Verify incident is in Phase 4 Incident Operations Store
      const fetched = IncidentOperationsService.getInstance().getIncident(
        1,
        inc.id,
      );
      expect(fetched).toBeDefined();
      expect(fetched?.status).toBe("OPEN");
    });
  });

  describe("NVR Failure Correlation (Item 20)", () => {
    it("should correlate NVR failure while keeping camera network status healthy", async () => {
      const correlator = PhysicalOTCorrelator.getInstance();
      const result = await correlator.correlateNVRFailure(
        1,
        110,
        "STORAGE_CRITICAL",
      );

      expect(result.correlation_type).toBe("NVR_FAILURE");
      expect(result.root_cause_asset_name).toBe("NVR-01");
      expect(result.incident.root_cause).toBe("NVR-01");
      expect(result.incident.source_type).toBe("CCTV");

      // Cameras are channels affected, but cameras themselves are not marked physically dead
      expect(result.impact_classification.physical_security_impact).toContain(
        "Recording unavailable",
      );
    });
  });

  describe("Industrial Switch → Automation Zone Correlation (Item 38 & 40)", () => {
    it("should correlate Industrial Switch outage impacting PLCs and HMIs into ONE operational incident", async () => {
      const correlator = PhysicalOTCorrelator.getInstance();
      const result = await correlator.correlateIndustrialSwitchToPLCOutage(
        1,
        301,
        "Industrial-SW-01",
      );

      expect(result.correlation_type).toBe("INDUSTRIAL_SWITCH_TO_PLC");
      expect(result.root_cause_asset_id).toBe(301);
      expect(result.root_cause_asset_name).toBe("Industrial-SW-01");
      expect(result.incident.source_type).toBe("OT");
      expect(result.incident.priority).toBe("P1");
      expect(result.incident.severity).toBe("CRITICAL");

      // Verifies safe OT language (Item 42)
      expect(result.impact_classification.ot_connectivity_impact).toContain(
        "Supervisory telemetry communication lost",
      );
      expect(
        result.impact_classification.ot_process_telemetry_impact,
      ).toContain("Process monitoring telemetry unavailable");
    });

    it("should correlate standalone PLC communication timeout", async () => {
      const correlator = PhysicalOTCorrelator.getInstance();
      const result = await correlator.correlatePLCCommunicationFailure(
        1,
        302,
        "PLC-01",
      );

      expect(result.correlation_type).toBe("PLC_FAILURE");
      expect(result.root_cause_asset_name).toBe("PLC-01");
      expect(result.incident.affected_asset_count).toBe(1);
      expect(result.incident.source_type).toBe("PLC");
    });
  });

  describe("Cross-Domain Incident Recovery (Item 65 Recovery)", () => {
    it("should recover correlated incident and resolve operational incident in Phase 4", async () => {
      const correlator = PhysicalOTCorrelator.getInstance();

      // Trigger cascade
      const corr = await correlator.correlateSwitchToCCTVOutage(
        1,
        101,
        "Access-SW-07",
      );
      const incidentId = corr.incident.id;

      // Recover
      const resolved = await correlator.recoverCorrelatedIncident(
        1,
        incidentId,
        "Switch back online; 35 cameras restored",
      );

      expect(resolved.status).toBe("RESOLVED");
      expect(resolved.resolution).toContain("Switch back online");

      // Active incidents list should now be cleared
      expect(correlator.getActiveCorrelatedIncidents().length).toBe(0);

      // Cameras in physical security service should be healthy
      const cam1 = PhysicalSecurityService.getInstance().getCameraHealth(
        1,
        201,
      );
      expect(cam1?.health_state).toBe("ONLINE");
    });
  });

  describe("Deterministic Demo Scenarios (Item 65)", () => {
    it("should execute deterministic Demo scenarios cleanly", async () => {
      const demos = IndustrialDemoScenarios.getInstance();

      // 1. CCTV stream failure scenario
      const cctvDemo = await demos.triggerCCTVStreamFailure(1);
      expect(cctvDemo.affectedCameras.length).toBe(3);
      expect(demos.getCurrentScenario()).toBe("CCTV_STREAM_FAILURE");

      // 2. Recovery
      const rec1 = await demos.triggerRecovery(1);
      expect(rec1.scenario).toBe("RECOVERY");
      expect(demos.getCurrentScenario()).toBeNull();

      // 3. NVR storage critical scenario
      const nvrDemo = await demos.triggerNVRStorageWarning(1);
      expect(nvrDemo.utilizationPct).toBe(98);
      expect(nvrDemo.incidentId).toBeDefined();

      // 4. Switch cascade scenario
      const switchDemo = await demos.triggerSwitchCameraCascade(1);
      expect(switchDemo.affectedCamerasCount).toBe(35);

      // 5. Full recovery
      const rec2 = await demos.triggerRecovery(1);
      expect(rec2.resolvedIncidentId).toBe(switchDemo.incidentId);
    });
  });
});
