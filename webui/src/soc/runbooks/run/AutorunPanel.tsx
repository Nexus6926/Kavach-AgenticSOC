/**
 * Agent auto-run affordances for a case's runbook run (Round 20 POC, added for the lab).
 *
 * Two pieces the Runbook tab shows around the run:
 *
 * - {@link AutorunChoice}: on a freshly started run with nothing done yet, a card that asks
 *   how the person wants to work it — triage it themselves step by step, or let the agent
 *   run the read-only investigative steps, AI-decide where the server allows it and draft a
 *   triage conclusion for review. The agent never runs a real-world Action and never changes
 *   the case verdict (#3); the choice only kicks off (or dismisses) the agent.
 *
 * - {@link RunSummary}: once the run has reached a conclusion, ONE consolidated "Triage
 *   conclusion" callout (the Record step's AI-written triage note, else the latest recorded
 *   decision). The completed steps themselves, with their results, already appear in the
 *   phase tabs' step rows below, so they are NOT repeated here. Run text is plain data (#9);
 *   nothing here changes the case (#3).
 */
import * as React from 'react';
import { Bot, Sparkles } from 'lucide-react';

import { Button } from '@/ui/button';
import type { RunbookRun } from '@/lib/types-runbooks';

import { isFinished, numberedSteps } from './model';

export interface AutorunChoiceProps {
  /** The agent is running right now. */
  busy: boolean;
  /** A failure from the last attempt, shown under the buttons. */
  error: string | null;
  /** The person chose to triage it themselves; the card hides. */
  onManual: () => void;
  /** The person asked the agent to run it. */
  onAuto: () => void;
}

/** "How do you want to work this runbook?": the manual / auto-run choice on a fresh run. */
export function AutorunChoice({ busy, error, onManual, onAuto }: AutorunChoiceProps) {
  return (
    <div className="rounded-lg border border-border bg-card p-4" data-autorun-choice="">
      <div className="flex items-start gap-2.5">
        <span
          aria-hidden
          className="mt-0.5 inline-flex size-8 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary"
        >
          <Bot className="size-4" />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold text-foreground">How do you want to work this runbook?</h3>
          <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
            Triage it yourself, step by step — or let the agent run the read-only investigative steps, decide where it
            can, and draft a triage conclusion for you to review. The agent never runs a real-world action and never
            changes the case verdict.
          </p>
          <div className="mt-3 flex flex-col gap-2 sm:flex-row">
            <Button onClick={busy ? undefined : onAuto} aria-busy={busy || undefined} aria-disabled={busy || undefined}>
              <Sparkles aria-hidden />
              {busy ? 'Agent is running…' : 'Auto-run with AI'}
            </Button>
            <Button variant="outline" onClick={onManual} disabled={busy}>
              Triage manually
            </Button>
          </div>
          {error ? (
            <p role="alert" className="mt-2 text-xs text-critical-text">
              {error}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export interface RunSummaryProps {
  run: RunbookRun;
}

/**
 * The run's final triage conclusion as one callout: the newest Record step's triage note,
 * else the newest recorded decision. The per-step detail lives in the phase tabs below, so
 * it is not repeated here. Renders nothing until the run has reached one.
 */
export function RunSummary({ run }: RunSummaryProps) {
  const finished = React.useMemo(() => numberedSteps(run).filter((s) => isFinished(s.state)), [run]);
  const recordNote =
    [...finished].reverse().find((s) => s.step.kind === 'record' && s.state.action_record?.outcome?.trim())?.state
      .action_record?.outcome ?? null;
  const lastDecision = [...finished].reverse().find((s) => s.state.decision)?.state.decision ?? null;
  if (!recordNote && !lastDecision) return null;

  return (
    <section className="rounded-md border border-primary/30 bg-primary/5 p-3" aria-label="Triage conclusion" data-run-conclusion="">
      <p className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-primary">
        <Bot className="size-3.5" aria-hidden />
        Triage conclusion
      </p>
      {recordNote ? (
        <p className="mt-1 whitespace-pre-wrap text-sm text-foreground [overflow-wrap:anywhere]">{recordNote}</p>
      ) : (
        <p className="mt-1 text-sm text-foreground">
          Recommended decision: <span className="font-medium">{lastDecision?.label}</span>
        </p>
      )}
      <p className="mt-1.5 text-2xs text-muted-foreground">
        A recommendation for your review. The agent never changes the case verdict; your case policy makes the call.
      </p>
    </section>
  );
}
