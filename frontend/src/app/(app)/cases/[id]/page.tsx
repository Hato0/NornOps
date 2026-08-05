"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";

import { Button } from "@/components/Button";
import { CaseForm } from "@/components/CaseForm";
import { Modal } from "@/components/Modal";
import { PageContainer } from "@/components/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import {
  createCaseNote,
  deleteCase,
  deleteCaseNote,
  exportCaseFile,
  getCase,
  listCaseNotes,
  listCaseIOCs,
  analyzePathEncyclopedia,
  isFilePathIOC,
  removeCaseIOC,
  updateCase,
  type Case,
  type CaseExportFormat,
  type CaseIOC,
  type CaseNote,
  type CaseStatus,
  type PathEncyclopediaResponse,
} from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useAuth } from "@/lib/auth";
import { VerdictBadge } from "@/components/VerdictBadge";

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2">
      <span className="text-xs uppercase tracking-wide text-faint">{label}</span>
      <span className="text-right text-sm text-fg">{children}</span>
    </div>
  );
}

export default function CaseDetailPage() {
  const { token, user } = useAuth();
  const router = useRouter();
  const params = useParams<{ id: string }>();
  const orgId = user?.memberships[0]?.organization_id ?? null;
  const caseId = Number(params.id);

  const [item, setItem] = useState<Case | null>(null);
  const [caseIOCs, setCaseIOCs] = useState<CaseIOC[] | null>(null);
  const [notes, setNotes] = useState<CaseNote[] | null>(null);
  const [noteContent, setNoteContent] = useState("");
  const [noteCaseIocId, setNoteCaseIocId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [iocsLoading, setIocsLoading] = useState(true);
  const [removingIocId, setRemovingIocId] = useState<number | null>(null);
  const [notesLoading, setNotesLoading] = useState(true);
  const [noteBusy, setNoteBusy] = useState(false);
  const [deletingNoteId, setDeletingNoteId] = useState<number | null>(null);
  const [exportingFormat, setExportingFormat] = useState<CaseExportFormat | null>(null);
  const [pathAnalyses, setPathAnalyses] = useState<Record<number, PathEncyclopediaResponse>>({});

  const load = useCallback(async () => {
    if (orgId == null || Number.isNaN(caseId)) return;
    setError(null);
    try {
      setItem(await getCase(orgId, caseId, token));
    } catch (err) {
      if (err instanceof Error && err.message.toLowerCase().includes("not found")) {
        setNotFound(true);
      } else {
        setError(err instanceof Error ? err.message : "Failed to load case.");
      }
    }
  }, [orgId, caseId, token]);

  useEffect(() => {
    load();
  }, [load]);

  const loadCaseIOCs = useCallback(async () => {
    if (orgId == null || Number.isNaN(caseId)) return;
    setIocsLoading(true);
    try {
      setCaseIOCs(await listCaseIOCs(orgId, caseId, token));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load case IOCs.");
    } finally {
      setIocsLoading(false);
    }
  }, [orgId, caseId, token]);

  useEffect(() => {
    loadCaseIOCs();
  }, [loadCaseIOCs]);

  useEffect(() => {
    const pathIOCs = (caseIOCs ?? []).filter((ioc) => isFilePathIOC(ioc.ioc_type, ioc.ioc_value));
    if (pathIOCs.length === 0) {
      setPathAnalyses({});
      return;
    }
    let active = true;
    Promise.all(
      pathIOCs.map(async (ioc) => {
        try {
          return [ioc.id, await analyzePathEncyclopedia(ioc.ioc_value, undefined, token)] as const;
        } catch {
          return null;
        }
      }),
    ).then((results) => {
      if (!active) return;
      setPathAnalyses(
        Object.fromEntries(results.filter((result): result is readonly [number, PathEncyclopediaResponse] => result !== null)),
      );
    });
    return () => {
      active = false;
    };
  }, [caseIOCs, token]);

  const loadCaseNotes = useCallback(async () => {
    if (orgId == null || Number.isNaN(caseId)) return;
    setNotesLoading(true);
    try {
      setNotes(await listCaseNotes(orgId, caseId, token));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load case notes.");
    } finally {
      setNotesLoading(false);
    }
  }, [orgId, caseId, token]);

  useEffect(() => {
    loadCaseNotes();
  }, [loadCaseNotes]);

  async function toggleStatus() {
    if (orgId == null || !item) return;
    const next: CaseStatus = item.status === "open" ? "closed" : "open";
    setBusy(true);
    setError(null);
    try {
      setItem(await updateCase(orgId, item.id, { status: next }, token));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update status.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (orgId == null || !item) return;
    const iocSummary = caseIOCs
      ? `${caseIOCs.length} linked IOC association(s)`
      : "all linked IOC associations";
    const noteSummary = notes ? `${notes.length} note(s)` : "all notes";
    const confirmation = [
      `Delete case "${item.title}"?`,
      `This permanently deletes the case, ${iocSummary}, and ${noteSummary}. The underlying IOC records will not be deleted.`,
      "This cannot be undone.",
    ].join("\n\n");
    if (!window.confirm(confirmation)) return;
    setBusy(true);
    setError(null);
    try {
      await deleteCase(orgId, item.id, token);
      router.push("/cases");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete case.");
      setBusy(false);
    }
  }

  async function handleRemoveIOC(ioc: CaseIOC) {
    if (orgId == null) return;
    if (!window.confirm(`Remove ${ioc.ioc_value} from this case?`)) return;
    setRemovingIocId(ioc.ioc_id);
    setError(null);
    try {
      await removeCaseIOC(orgId, caseId, ioc.ioc_id, token);
      setCaseIOCs((current) => current?.filter((item) => item.ioc_id !== ioc.ioc_id) ?? current);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove IOC from case.");
    } finally {
      setRemovingIocId(null);
    }
  }

  async function handleAddNote(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (orgId == null || !item) return;
    const content = noteContent.trim();
    if (!content) return;

    setNoteBusy(true);
    setError(null);
    try {
      const note = await createCaseNote(
        orgId,
        item.id,
        {
          content,
          case_ioc_id: noteCaseIocId ? Number(noteCaseIocId) : null,
        },
        token,
      );
      setNotes((current) => (current ? [note, ...current] : [note]));
      setNoteContent("");
      setNoteCaseIocId("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add note.");
    } finally {
      setNoteBusy(false);
    }
  }

  async function handleDeleteNote(note: CaseNote) {
    if (orgId == null || !item) return;
    if (!window.confirm("Delete this note? This cannot be undone.")) return;

    setDeletingNoteId(note.id);
    setError(null);
    try {
      await deleteCaseNote(orgId, item.id, note.id, token);
      setNotes((current) => current?.filter((item) => item.id !== note.id) ?? current);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete note.");
    } finally {
      setDeletingNoteId(null);
    }
  }

  async function handleExport(format: CaseExportFormat) {
    if (orgId == null || !item) return;
    const previewWindow = format === "html" ? window.open("about:blank", "_blank") : null;
    if (format === "html" && !previewWindow) {
      setError("The HTML export could not open. Allow pop-ups for this site and try again.");
      return;
    }

    setExportingFormat(format);
    setError(null);
    try {
      const blob = await exportCaseFile(orgId, item.id, format, token);
      const objectUrl = URL.createObjectURL(blob);
      if (format === "html" && previewWindow) {
        previewWindow.location.href = objectUrl;
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
      } else {
        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = `case-${item.id}.${format}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1_000);
      }
    } catch (err) {
      previewWindow?.close();
      setError(err instanceof Error ? err.message : `Failed to export case as ${format}.`);
    } finally {
      setExportingFormat(null);
    }
  }

  const backLink = (
    <Link href="/cases" className="text-sm text-muted transition hover:text-fg">
      ← Back to cases
    </Link>
  );

  if (notFound) {
    return (
      <PageContainer title="Case not found" actions={backLink}>
        <p className="text-sm text-faint">
          This case does not exist or is not part of your organization.
        </p>
      </PageContainer>
    );
  }

  if (!item) {
    return (
      <PageContainer title="Case" actions={backLink}>
        {error ? (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
            {error}
          </div>
        ) : (
          <p className="text-sm text-faint">Loading case…</p>
        )}
      </PageContainer>
    );
  }

  const actions = (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <div className="flex items-center gap-1.5" aria-label="Export case">
        {(["json", "csv", "html"] as const).map((format) => (
          <button
            key={format}
            type="button"
            onClick={() => handleExport(format)}
            disabled={busy || exportingFormat != null}
            className="rounded-md border border-edge-strong px-2.5 py-2 text-xs font-medium uppercase tracking-wide text-fg-secondary transition hover:border-edge-strong hover:text-fg disabled:cursor-not-allowed disabled:opacity-50"
          >
            {exportingFormat === format ? "Exporting…" : format}
          </button>
        ))}
      </div>
      <button
        type="button"
        onClick={toggleStatus}
        disabled={busy}
        className="rounded-md border border-edge-strong px-3 py-2 text-sm text-fg transition hover:border-edge-strong disabled:opacity-50"
      >
        {item.status === "open" ? "Close case" : "Reopen case"}
      </button>
      <Button type="button" onClick={() => setEditing(true)}>
        Edit
      </Button>
    </div>
  );

  return (
    <PageContainer title={item.title} actions={actions}>
      {backLink}

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid gap-6 md:grid-cols-3">
        <div className="space-y-4 md:col-span-2">
          <div className="rounded-xl border border-edge bg-panel p-5">
            <h2 className="text-sm font-semibold text-fg-secondary">Description</h2>
            <p className="mt-2 whitespace-pre-wrap text-sm text-fg-secondary">
              {item.description || <span className="text-faint">No description.</span>}
            </p>
          </div>

          <div className="rounded-xl border border-edge bg-panel p-5">
            <h2 className="text-sm font-semibold text-fg-secondary">Tags</h2>
            {item.tags.length > 0 ? (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {item.tags.map((tag) => (
                  <span
                    key={tag}
                    className="inline-flex items-center rounded-md bg-elevated px-2 py-0.5 text-xs text-fg-secondary ring-1 ring-inset ring-edge"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-sm text-faint">No tags.</p>
            )}
          </div>

          <div className="rounded-xl border border-edge bg-panel p-5">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-fg-secondary">Notes</h2>
              {notes && <span className="text-xs text-faint">{notes.length}</span>}
            </div>

            <form onSubmit={handleAddNote} className="mt-3 space-y-3">
              <textarea
                value={noteContent}
                onChange={(event) => setNoteContent(event.target.value)}
                rows={3}
                maxLength={10000}
                placeholder="Add a note for the investigation"
                className="w-full resize-y rounded-md border border-edge bg-canvas/50 p-3 text-sm text-fg placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="flex min-w-0 items-center gap-2 text-xs text-faint">
                  <span className="whitespace-nowrap">Related IOC</span>
                  <select
                    value={noteCaseIocId}
                    onChange={(event) => setNoteCaseIocId(event.target.value)}
                    disabled={!caseIOCs || caseIOCs.length === 0}
                    className="min-w-0 max-w-[15rem] rounded-md border border-edge bg-canvas/50 px-2 py-1.5 text-xs text-fg-secondary focus:border-accent focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <option value="">None</option>
                    {caseIOCs?.map((ioc) => (
                      <option key={ioc.id} value={ioc.id}>
                        {ioc.ioc_type}: {ioc.ioc_value}
                      </option>
                    ))}
                  </select>
                </label>
                <Button type="submit" disabled={noteBusy || !noteContent.trim()}>
                  {noteBusy ? "Adding…" : "Add note"}
                </Button>
              </div>
            </form>

            <div className="mt-5 border-t border-edge">
              {notesLoading ? (
                <p className="pt-4 text-sm text-faint">Loading notes…</p>
              ) : notes && notes.length > 0 ? (
                <div className="divide-y divide-edge">
                  {notes.map((note) => {
                    const relatedIoc = caseIOCs?.find((ioc) => ioc.id === note.case_ioc_id);
                    return (
                      <article key={note.id} className="py-4 first:pt-4 last:pb-0">
                        <div className="flex items-start justify-between gap-4">
                          <div className="min-w-0">
                            <p className="whitespace-pre-wrap break-words text-sm text-fg-secondary">
                              {note.content}
                            </p>
                            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-faint">
                              <span>{formatDateTime(note.created_at)}</span>
                              <span>{note.author_id != null ? `User #${note.author_id}` : "Unknown author"}</span>
                              {relatedIoc && (
                                <Link
                                  href={`/iocs/${encodeURIComponent(relatedIoc.ioc_value)}?type=${encodeURIComponent(relatedIoc.ioc_type)}`}
                                  className="text-accent hover:text-accent"
                                >
                                  {relatedIoc.ioc_type}: {relatedIoc.ioc_value}
                                </Link>
                              )}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleDeleteNote(note)}
                            disabled={deletingNoteId === note.id}
                            className="shrink-0 text-xs text-rose-300 transition hover:text-rose-200 disabled:opacity-50"
                          >
                            {deletingNoteId === note.id ? "Deleting…" : "Delete"}
                          </button>
                        </div>
                      </article>
                    );
                  })}
                </div>
              ) : (
                <p className="pt-4 text-sm text-faint">No notes yet. Add the first investigation note above.</p>
              )}
            </div>
          </div>

          <div className="rounded-xl border border-edge bg-panel p-5">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-fg-secondary">Linked IOCs</h2>
              {caseIOCs && <span className="text-xs text-faint">{caseIOCs.length}</span>}
            </div>

            {iocsLoading ? (
              <p className="mt-3 text-sm text-faint">Loading linked IOCs…</p>
            ) : caseIOCs && caseIOCs.length > 0 ? (
              <div className="mt-3 overflow-x-auto">
                <table className="min-w-full text-left text-xs">
                  <thead className="border-b border-edge text-[10px] uppercase tracking-wide text-faint">
                    <tr>
                      <th className="px-2 py-2 font-medium">IOC</th>
                      <th className="px-2 py-2 font-medium">Type</th>
                      <th className="px-2 py-2 font-medium">Score</th>
                      <th className="px-2 py-2 font-medium">Verdict</th>
                      <th className="px-2 py-2 font-medium">Explanation</th>
                      <th className="px-2 py-2 font-medium">Added by</th>
                      <th className="px-2 py-2 font-medium">Added at</th>
                      <th className="px-2 py-2 font-medium">Path check</th>
                      <th className="px-2 py-2" />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-edge">
                    {caseIOCs.map((ioc) => (
                      <tr key={ioc.id} className="align-top hover:bg-panel-strong/50">
                        <td className="max-w-[12rem] px-2 py-2 font-mono text-fg">
                          <Link
                            href={`/iocs/${encodeURIComponent(ioc.ioc_value)}?type=${encodeURIComponent(ioc.ioc_type)}`}
                            className="block truncate hover:text-accent"
                            title={ioc.ioc_value}
                          >
                            {ioc.ioc_value}
                          </Link>
                        </td>
                        <td className="whitespace-nowrap px-2 py-2 text-muted">{ioc.ioc_type}</td>
                        <td className="whitespace-nowrap px-2 py-2 text-fg-secondary">
                          {ioc.snapshot_score ?? "—"}
                        </td>
                        <td className="px-2 py-2">
                          <VerdictBadge label={ioc.snapshot_verdict ?? "invalid"} />
                        </td>
                        <td
                          className="max-w-[16rem] truncate px-2 py-2 text-muted"
                          title={ioc.snapshot_explanation ?? ""}
                        >
                          {ioc.snapshot_explanation || "—"}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2 text-muted">
                          {ioc.added_by != null ? `User #${ioc.added_by}` : "—"}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2 text-muted">
                          {formatDateTime(ioc.added_at)}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2">
                          {isFilePathIOC(ioc.ioc_type, ioc.ioc_value) ? (
                            <div className="flex items-center gap-2">
                              {pathAnalyses[ioc.id] ? (
                                <VerdictBadge label={pathAnalyses[ioc.id].summary.verdict} />
                              ) : (
                                <span className="text-faint" title="Path analysis unavailable">
                                  —
                                </span>
                              )}
                              <Link
                                href={`/path-encyclopedia?path=${encodeURIComponent(ioc.ioc_value)}&auto=1`}
                                className="text-accent hover:text-accent"
                              >
                                View details
                              </Link>
                            </div>
                          ) : (
                            <span className="text-faint">—</span>
                          )}
                        </td>
                        <td className="px-2 py-2 text-right">
                          <button
                            type="button"
                            onClick={() => handleRemoveIOC(ioc)}
                            disabled={removingIocId === ioc.ioc_id}
                            className="whitespace-nowrap text-rose-300 transition hover:text-rose-200 disabled:opacity-50"
                          >
                            {removingIocId === ioc.ioc_id ? "Removing…" : "Remove"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="mt-3 text-sm text-faint">No IOCs linked to this case.</p>
            )}
          </div>
        </div>

        <aside className="space-y-4">
          <div className="rounded-xl border border-edge bg-panel p-5">
            <div className="divide-y divide-edge">
              <DetailRow label="Status">
                <StatusBadge status={item.status} />
              </DetailRow>
              <DetailRow label="Case ID">#{item.id}</DetailRow>
              <DetailRow label="Created by">
                {item.created_by != null ? `User #${item.created_by}` : "—"}
              </DetailRow>
              <DetailRow label="Created">{formatDateTime(item.created_at)}</DetailRow>
              <DetailRow label="Updated">{formatDateTime(item.updated_at)}</DetailRow>
            </div>
          </div>

          <button
            type="button"
            onClick={handleDelete}
            disabled={busy}
            className="w-full rounded-md border border-rose-500/30 px-3 py-2 text-sm text-rose-300 transition hover:bg-rose-500/10 disabled:opacity-50"
          >
            Delete case
          </button>
        </aside>
      </div>

      {editing && orgId != null && (
        <Modal title="Edit case" onClose={() => setEditing(false)}>
          <CaseForm
            submitLabel="Save changes"
            initial={{
              title: item.title,
              description: item.description ?? "",
              status: item.status,
              tags: item.tags,
            }}
            onCancel={() => setEditing(false)}
            onSubmit={async (values) => {
              const updated = await updateCase(
                orgId,
                item.id,
                {
                  title: values.title,
                  description: values.description || null,
                  status: values.status,
                  tags: values.tags,
                },
                token,
              );
              setItem(updated);
              setEditing(false);
            }}
          />
        </Modal>
      )}
    </PageContainer>
  );
}
