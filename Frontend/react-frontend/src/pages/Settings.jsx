import { useEffect, useState } from "react";
import { apiFetch } from "../api";
import { useAuth } from "../context/useAuth";
import { isSuperAdmin } from "../permissions";

function Settings() {
  const { user } = useAuth();
  const canEditSystem = isSuperAdmin(user?.roleCode);

  const [ocrThreshold, setOcrThreshold] = useState("75");
  const [autoFollowupDays, setAutoFollowupDays] = useState("7");
  const [allowPublicReg, setAllowPublicReg] = useState(true);
  const [enforceRevoked, setEnforceRevoked] = useState(true);
  const [maxUploadMb, setMaxUploadMb] = useState("10");
  const [savedNotice, setSavedNotice] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let active = true;
    apiFetch("/api/settings")
      .then((data) => {
        if (!active) return;
        if (data.ocr_confidence_threshold != null) {
          setOcrThreshold(String(data.ocr_confidence_threshold));
        }
        if (data.auto_followup_days != null) {
          setAutoFollowupDays(String(data.auto_followup_days));
        }
        if (Array.isArray(data.settings)) {
          const map = Object.fromEntries(data.settings.map((s) => [s.key, s.value]));
          if (typeof map.allow_public_registration === "boolean") {
            setAllowPublicReg(map.allow_public_registration);
          }
          if (typeof map.enforce_token_revocation === "boolean") {
            setEnforceRevoked(map.enforce_token_revocation);
          }
          if (map.max_upload_size_mb != null) {
            setMaxUploadMb(String(map.max_upload_size_mb));
          }
        }
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSaveOperational(e) {
    e.preventDefault();
    setSavedNotice("");
    setError("");
    setSaving(true);
    try {
      const res = await apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          ocr_confidence_threshold: Number(ocrThreshold),
          auto_followup_days: Number(autoFollowupDays),
        }),
      });
      setSavedNotice(res.message || "Operational settings saved to PostgreSQL.");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleSaveSystem(e) {
    e.preventDefault();
    setSavedNotice("");
    setError("");
    setSaving(true);
    try {
      const res = await apiFetch("/api/settings", {
        method: "PUT",
        body: JSON.stringify({
          settings: [
            { key: "allow_public_registration", value: allowPublicReg, scope: "SYSTEM" },
            { key: "enforce_token_revocation", value: enforceRevoked, scope: "SYSTEM" },
            { key: "max_upload_size_mb", value: Number(maxUploadMb), scope: "SYSTEM" },
          ],
        }),
      });
      setSavedNotice(res.message || "System settings saved to PostgreSQL.");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div>
          <div className="crumb">ADMINISTRATION / SETTINGS</div>
          <h1>{canEditSystem ? "System & Operational Settings" : "Operational Settings"}</h1>
          <p className="sub">
            {canEditSystem
              ? "Manage persistent PostgreSQL operational rules and SUPER_ADMIN system-level configuration."
              : "Configure operational OCR and follow-up settings. System-level settings require SUPER_ADMIN."}
          </p>
        </div>
      </div>

      {error && (
        <div className="notice" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      {savedNotice && (
        <div className="notice info" style={{ marginBottom: 16 }}>
          {savedNotice}
        </div>
      )}

      <div className="grid two-col">
        <form className="panel" onSubmit={handleSaveOperational}>
          <h2>Operational Settings</h2>
          <div className="form-grid">
            <div className="form-group">
              <label htmlFor="ocrThreshold">OCR Confidence Threshold (%)</label>
              <input
                id="ocrThreshold"
                type="number"
                min="0"
                max="100"
                value={ocrThreshold}
                onChange={(e) => {
                  setSavedNotice("");
                  setOcrThreshold(e.target.value);
                }}
              />
            </div>
            <div className="form-group">
              <label htmlFor="autoFollowupDays">
                Follow-up Reminder (Days)
              </label>
              <input
                id="autoFollowupDays"
                type="number"
                min="1"
                max="90"
                value={autoFollowupDays}
                onChange={(e) => {
                  setSavedNotice("");
                  setAutoFollowupDays(e.target.value);
                }}
              />
            </div>
          </div>
          <div style={{ marginTop: 16 }}>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Saving..." : "Save Operational Settings"}
            </button>
          </div>
        </form>

        <section className="panel">
          <h2>Active Session</h2>
          <div className="table-wrap">
            <table>
              <tbody>
                <tr>
                  <th>Name</th>
                  <td>{user?.name || "—"}</td>
                </tr>
                <tr>
                  <th>Email</th>
                  <td>{user?.email || "—"}</td>
                </tr>
                <tr>
                  <th>Role</th>
                  <td>{user?.role ? `${user.role} (${user.roleCode})` : "Pending sync"}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {canEditSystem && (
        <form className="panel" style={{ marginTop: 16 }} onSubmit={handleSaveSystem}>
          <h2>System-Level Configuration (SUPER_ADMIN Only)</h2>
          <div className="form-grid">
            <div className="form-group">
              <label htmlFor="maxUploadMb">Max Upload Size (MB)</label>
              <input
                id="maxUploadMb"
                type="number"
                min="1"
                max="50"
                value={maxUploadMb}
                onChange={(e) => setMaxUploadMb(e.target.value)}
              />
            </div>
            <div className="form-group" style={{ justifyContent: "center" }}>
              <label>
                <input
                  type="checkbox"
                  checked={allowPublicReg}
                  onChange={(e) => setAllowPublicReg(e.target.checked)}
                />{" "}
                Allow Public Claimant Registration
              </label>
            </div>
            <div className="form-group" style={{ justifyContent: "center" }}>
              <label>
                <input
                  type="checkbox"
                  checked={enforceRevoked}
                  onChange={(e) => setEnforceRevoked(e.target.checked)}
                />{" "}
                Enforce Firebase Token Revocation Checks
              </label>
            </div>
          </div>
          <div style={{ marginTop: 16 }}>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Saving..." : "Save System Settings"}
            </button>
          </div>
        </form>
      )}
    </>
  );
}

export default Settings;
