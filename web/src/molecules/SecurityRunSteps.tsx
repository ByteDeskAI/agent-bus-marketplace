import { Badge, type BadgeTone } from '@ryanhelms/ui';
import type { SecurityCheckStepResult } from '../../../shared/contracts';

const STEP_TONE: Readonly<Record<SecurityCheckStepResult['status'], BadgeTone>> = {
  passed: 'ok',
  warning: 'warn',
  failed: 'crit',
  skipped: 'neutral',
};

export function SecurityRunSteps({ steps }: { steps: readonly SecurityCheckStepResult[] }) {
  if (steps.length === 0) {
    return <p style={{ margin: 0, color: 'var(--text-300)' }}>Waiting for workflow steps...</p>;
  }
  return (
    <ol className="abm-step-list">
      {steps.map((step) => (
        <li key={`${step.step_index}-${step.key}`} className="abm-step-item">
          <span className="abm-mono" style={{ color: 'var(--text-300)', fontWeight: 600 }}>
            #{step.step_index}
          </span>
          <div>
            <div style={{ fontWeight: 600, color: 'var(--text-100)' }}>{step.label}</div>
            <div style={{ fontSize: 13, color: 'var(--text-200)', marginTop: 2 }}>{step.summary}</div>
          </div>
          <div className="abm-row">
            <span className="abm-mono" style={{ fontSize: 11, color: 'var(--text-300)' }}>
              {step.duration_ms}ms
            </span>
            <Badge tone={STEP_TONE[step.status]}>{step.status}</Badge>
          </div>
        </li>
      ))}
    </ol>
  );
}
