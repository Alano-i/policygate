import { Moon, Sun } from "lucide-react";
import { BrandLogo } from "./BrandLogo";
import { NetworkingGuideModal } from "./NetworkingGuideModal";

export interface LoginViewProps {
  dark: boolean;
  busy: boolean;
  error: string;
  loginGuideOpen: boolean;
  onToggleTheme: () => void;
  onSubmitToken: (token: string) => Promise<void> | void;
  onOpenGuide: () => void;
  onCloseGuide: () => void;
}

export function LoginView({
  dark,
  busy,
  error,
  loginGuideOpen,
  onToggleTheme,
  onSubmitToken,
  onOpenGuide,
  onCloseGuide,
}: LoginViewProps) {
  return (
    <main className="min-h-screen grid place-items-center p-6 pg-app-shell">
      <form
        className="pp-card pg-page-enter p-8 space-y-5 w-full max-w-sm"
        onSubmit={async (event) => {
          event.preventDefault();
          const token = String(new FormData(event.currentTarget).get("token") ?? "");
          await onSubmitToken(token);
        }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h1 className="flex gap-2 items-center font-semibold text-xl">
              <BrandLogo size={26} /> PolicyGate
            </h1>
            <p className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>
              统一网关控制与策略中心
            </p>
          </div>
          <button
            type="button"
            className="pp-btn !p-1.5 shrink-0"
            onClick={onToggleTheme}
            title={dark ? "切换到浅色模式" : "切换到深色模式"}
            aria-label="切换深浅色"
            aria-pressed={dark}
            data-testid="login-theme-toggle"
          >
            {dark ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>
        <input
          type="text"
          name="username"
          value="admin"
          readOnly
          autoComplete="username"
          tabIndex={-1}
          aria-hidden="true"
          className="sr-only"
        />
        <label className="block text-sm">
          管理令牌
          <input
            name="token"
            className="pp-input mt-2 w-full"
            type="password"
            required
            autoComplete="current-password"
            autoFocus
          />
        </label>
        {error && (
          <p role="alert" className="text-sm" style={{ color: "var(--critical-ink)" }}>
            {error}
          </p>
        )}
        <button type="submit" className="pp-btn pp-btn-primary w-full" disabled={busy}>
          {busy ? "正在登录..." : "登录"}
        </button>
        <div className="pt-1 text-center">
          <button
            type="button"
            className="text-xs underline bg-transparent border-0 cursor-pointer"
            style={{ color: "var(--text-muted)" }}
            onClick={onOpenGuide}
          >
            组网与离线排障手册
          </button>
        </div>
      </form>
      <NetworkingGuideModal
        offline
        open={loginGuideOpen}
        onClose={onCloseGuide}
        initialTab="rescue"
      />
    </main>
  );
}
