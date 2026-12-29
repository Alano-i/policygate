import React, { useState } from "react";
import { Eye, EyeOff } from "lucide-react";

export interface SecretInputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "type"> {
  showLabel?: string;
  hideLabel?: string;
  wrapperClassName?: string;
  visible?: boolean;
  onVisibleChange?: (visible: boolean) => void;
}

export const SecretInput = React.forwardRef<HTMLInputElement, SecretInputProps>(
  function SecretInput(
    {
      className = "",
      wrapperClassName = "",
      showLabel = "显示密钥",
      hideLabel = "隐藏密钥",
      visible,
      onVisibleChange,
      disabled,
      ...rest
    },
    ref
  ) {
    const [internalRevealed, setInternalRevealed] = useState(false);
    const isControlled = visible !== undefined;
    const revealed = isControlled ? visible : internalRevealed;

    const handleToggle = () => {
      const next = !revealed;
      if (!isControlled) {
        setInternalRevealed(next);
      }
      onVisibleChange?.(next);
    };

    return (
      <div className={`relative flex items-center ${wrapperClassName}`.trim()}>
        <input
          ref={ref}
          type={revealed ? "text" : "password"}
          disabled={disabled}
          className={`pp-input w-full !pr-9 ${className}`.trim()}
          {...rest}
        />
        <button
          type="button"
          disabled={disabled}
          onClick={handleToggle}
          aria-label={revealed ? hideLabel : showLabel}
          aria-pressed={revealed}
          title={revealed ? hideLabel : showLabel}
          className="absolute right-1.5 inline-flex items-center justify-center w-7 h-7 rounded-md bg-transparent border-0 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
          style={{ color: "var(--text-muted)" }}
        >
          {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
        </button>
      </div>
    );
  }
);
