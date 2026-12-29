import { EnrollForm } from "./EnrollForm.tsx";

interface UnenrolledViewProps {
  isEnrolling: boolean;
  errorMessage: string;
  onClearError: () => void;
  onEnrollCode: (code: string) => Promise<boolean>;
}

export function UnenrolledView({
  isEnrolling,
  errorMessage,
  onClearError,
  onEnrollCode,
}: UnenrolledViewProps) {
  return (
    <section aria-label="激活网关配置" className="px-3.5 py-3">
      <EnrollForm
        isSubmitting={isEnrolling}
        errorMessage={errorMessage}
        onClearError={onClearError}
        onSubmit={onEnrollCode}
        autoFocus
      />
    </section>
  );
}
