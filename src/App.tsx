import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./lib/api";
import { useTheme } from "./lib/theme";
import type { VaultLockedEvent, VaultStatus } from "./lib/types";
import { UnlockScreen } from "./features/unlock/UnlockScreen";
import { VaultWorkspace } from "./features/vault/VaultWorkspace";
import { ToastStack, type ToastMessage } from "./components/Toast";

export default function App() {
  const { mode, cycleTheme } = useTheme();
  const [status, setStatus] = useState<VaultStatus>({
    unlocked: false,
    vault_path: null,
    item_count: 0,
  });
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback(
    (text: string, tone: "success" | "error" | "info" = "success") => {
      const id = Date.now() + Math.random();
      setToasts((prev) => [...prev, { id, text, tone }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3000);
    },
    [],
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  useEffect(() => {
    api
      .getVaultStatus()
      .then(setStatus)
      .catch(() => {});
  }, []);

  // Listen to backend auto-lock and manual lock events
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen<VaultLockedEvent>("vault:locked", (event) => {
      setStatus({ unlocked: false, vault_path: null, item_count: 0 });
      if (event.payload?.reason === "inactivity") {
        notify("Vault auto-locked after inactivity", "info");
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, [notify]);

  return (
    <>
      {status.unlocked ? (
        <VaultWorkspace
          vaultPath={status.vault_path}
          themeMode={mode}
          onCycleTheme={cycleTheme}
          onLocked={(silent?: boolean) => {
            setStatus({ unlocked: false, vault_path: null, item_count: 0 });
            if (!silent) {
              notify("Vault locked", "info");
            }
          }}
          onNotify={notify}
        />
      ) : (
        <UnlockScreen
          themeMode={mode}
          onCycleTheme={cycleTheme}
          onUnlocked={(next) => {
            setStatus(next);
            notify("Vault unlocked");
          }}
        />
      )}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}
