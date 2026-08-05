"use client";

import { useState, type FormEvent } from "react";

import { Button } from "@/components/Button";
import { TextField } from "@/components/TextField";
import type { CaseStatus } from "@/lib/api";

export type CaseFormValues = {
  title: string;
  description: string;
  status: CaseStatus;
  tags: string[];
};

type Props = {
  initial?: Partial<CaseFormValues>;
  submitLabel: string;
  onSubmit: (values: CaseFormValues) => Promise<void>;
  onCancel?: () => void;
};

function parseTags(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const tag of raw.split(",").map((t) => t.trim())) {
    if (tag && !seen.has(tag)) {
      seen.add(tag);
      out.push(tag);
    }
  }
  return out;
}

export function CaseForm({ initial, submitLabel, onSubmit, onCancel }: Props) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [status, setStatus] = useState<CaseStatus>(initial?.status ?? "open");
  const [tagsInput, setTagsInput] = useState((initial?.tags ?? []).join(", "));
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSubmit({
        title: title.trim(),
        description: description.trim(),
        status,
        tags: parseTags(tagsInput),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <TextField
        id="case-title"
        label="Title"
        value={title}
        onChange={(e) => setTitle(e.target.value)}
        placeholder="Suspicious login activity"
        maxLength={255}
        autoFocus
      />

      <label htmlFor="case-description" className="block space-y-1">
        <span className="text-sm text-fg-secondary">Description</span>
        <textarea
          id="case-description"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          rows={4}
          placeholder="What are we investigating?"
          className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
        />
      </label>

      <label htmlFor="case-status" className="block space-y-1">
        <span className="text-sm text-fg-secondary">Status</span>
        <select
          id="case-status"
          value={status}
          onChange={(e) => setStatus(e.target.value as CaseStatus)}
          className="w-full rounded-md border border-edge-strong bg-panel-strong px-3 py-2 text-sm text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
        >
          <option value="open">Open</option>
          <option value="closed">Closed</option>
        </select>
      </label>

      <TextField
        id="case-tags"
        label="Tags"
        value={tagsInput}
        onChange={(e) => setTagsInput(e.target.value)}
        placeholder="phishing, credential-theft (comma-separated)"
      />

      {error && <p className="text-sm text-rose-400">{error}</p>}

      <div className="flex items-center justify-end gap-2 pt-1">
        {onCancel && (
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md px-3 py-2 text-sm text-muted transition hover:text-fg"
          >
            Cancel
          </button>
        )}
        <Button type="submit" disabled={saving}>
          {saving ? "Saving…" : submitLabel}
        </Button>
      </div>
    </form>
  );
}
