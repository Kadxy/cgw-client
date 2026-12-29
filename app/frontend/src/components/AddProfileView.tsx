import { ChevronLeft } from "lucide-react";
import { EnrollForm } from "./EnrollForm.tsx";

interface AddProfileViewProps {
  isSubmitting: boolean;
  errorMessage: string;
  onClearError: () => void;
  onBack: () => void;
  onSubmit: (code: string) => Promise<boolean>;
}

export function AddProfileView({
  isSubmitting,
  errorMessage,
  onClearError,
  onBack,
  onSubmit,
}: AddProfileViewProps) {
  return (
    <section aria-label="添加激活码" className="flex flex-col">
      <header className="flex h-[40px] items-center gap-1 px-2">
        <button
          type="button"
          onClick={onBack}
          disabled={isSubmitting}
          aria-label="返回"
          className="inline-flex h-[26px] items-center gap-0.5 rounded-pill pl-1 pr-2 text-[12.5px] font-medium text-ink-secondary hover:bg-item-hover hover:text-ink active:bg-item-press disabled:opacity-45 os-focus tactile-transition cursor-pointer"
        >
          <ChevronLeft className="h-4 w-4 shrink-0" strokeWidth={2.1} />
          <span>返回</span>
        </button>
        <h2 className="flex-1 pr-12 text-center text-[13px] font-semibold tracking-[-0.015em] text-ink">
          添加激活码
        </h2>
      </header>

      <div className="popover-divider" />

      <div className="px-3.5 py-3.5">
        <EnrollForm
          isSubmitting={isSubmitting}
          errorMessage={errorMessage}
          onClearError={onClearError}
          onSubmit={onSubmit}
          autoFocus
        />
      </div>
    </section>
  );
}
