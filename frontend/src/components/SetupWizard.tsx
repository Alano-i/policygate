import { SystemSettings } from "../pages/SystemSettings";

export interface SetupWizardProps {
  reopenMode?: boolean;
  onCompleted: () => void | Promise<void>;
  onCancel?: () => void;
  onLogout?: () => void;
  logoutBusy?: boolean;
}

// Both entry points share section snapshots, validation, serialization and retry behavior.
export function SetupWizard(props: SetupWizardProps) {
  return <main className="mx-auto max-w-5xl min-w-0 p-3 sm:p-6">
    <SystemSettings wizard={props} onSettingsChanged={() => {}} />
  </main>;
}
