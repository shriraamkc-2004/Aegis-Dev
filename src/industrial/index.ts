/**
 * Aegis Phase 6: Physical Security, CCTV/NVR Monitoring & Safe OT/SCADA Visibility
 * Unified Export Module
 */

export * from "../physical_security/types.js";
export * from "../physical_security/cctv_collector.js";
export * from "../physical_security/nvr_collector.js";
export * from "../physical_security/access_control_collector.js";
export * from "../physical_security/service.js";

export * from "../ot_scada/types.js";
export * from "../ot_scada/ot_safety_guard.js";
export * from "../ot_scada/modbus_reader.js";
export * from "../ot_scada/opcua_reader.js";
export * from "../ot_scada/dnp3_reader.js";
export * from "../ot_scada/ot_collector.js";
export * from "../ot_scada/service.js";

export * from "./correlator.js";
export * from "./demo_scenarios.js";
export * from "./routes/physical_security_routes.js";
export * from "./routes/ot_scada_routes.js";
export * from "./routes/demo_routes.js";
