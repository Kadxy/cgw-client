import { ArrowRight, Loader2 } from "lucide-react";
import { type FormEvent, useId, useRef, useState } from "react";

interface EnrollFormProps {
  isSubmitting: boolean;
  errorMessage?: string;
  onClearError?: () => void;
  onSubmit: (code: string) => Promise<boolean>;
  autoFocus?: boolean;
}

export function EnrollForm({
  isSubmitting,
  errorMessage = "",
  onClearError,
  onSubmit,
  autoFocus = false,
}: EnrollFormProps) {
  const inputId = useId();
  const [code, setCode] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  const trimmed = code.trim();
  const canSubmit = trimmed.length > 0 && !isSubmitting;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canSubmit) {
      return;
    }
    const ok = await onSubmit(trimmed);
    if (ok) {
      setCode("");
    } else {
      inputRef.current?.focus();
    }
  };

  return (
    <form onSubmit={handleSubmit}>
      <label htmlFor={inputId} className="sr-only">
        激活码
      </label>

      <div className="relative flex items-center">
        <input
          ref={inputRef}
          id={inputId}
          type="text"
          value={code}
          onChange={(e) => {
            setCode(e.target.value);
            if (errorMessage && onClearError) {
              onClearError();
            }
          }}
          disabled={isSubmitting}
          autoFocus={autoFocus}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          aria-invalid={Boolean(errorMessage)}
          placeholder="输入激活码"
          className="os-input h-[28px] w-full pl-2.5 pr-8 text-[13px] font-normal leading-normal placeholder:text-ink-tertiary disabled:opacity-50"
        />

        <button
          type="submit"
          disabled={!canSubmit}
          aria-label="激活并连接"
          title="激活并连接"
          className={`absolute right-1 inline-flex h-[20px] w-[20px] items-center justify-center rounded-[5px] active:scale-[0.94] os-focus tactile-transition ${
            isSubmitting || canSubmit
              ? "bg-accent text-accent-ink hover:bg-accent-hover cursor-pointer"
              : "bg-transparent text-ink-quaternary pointer-events-none"
          }`}
        >
          {isSubmitting
            ? <Loader2 className="h-3 w-3 animate-spin" />
            : <ArrowRight className="h-3.5 w-3.5" strokeWidth={2.2} />}
        </button>
      </div>

      {errorMessage && (
        <p role="alert" className="mt-1.5 text-[11.5px] leading-[16px] text-signal-danger">
          {errorMessage}
        </p>
      )}
    </form>
  );
}
