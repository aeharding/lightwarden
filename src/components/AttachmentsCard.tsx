import { useEffect, useRef, useState } from "preact/hooks";
import { applyRangeToggle } from "../hooks/useKeyboardNav";
import type { CipherView } from "../lib/types";
import { IconCheck, IconDownload, IconPaperclip, IconTrash, IconUpload, IconX } from "./Icons";

export type AttachmentItem = NonNullable<CipherView["attachments"]>[number];

interface AttachmentsCardProps {
  cipher: CipherView;
  canEdit: boolean;
  onUploadFiles: (cipher: CipherView, files: File[]) => Promise<void>;
  onDownload: (cipher: CipherView, attachment: AttachmentItem) => Promise<void>;
  onDeleteMany: (cipher: CipherView, attachments: AttachmentItem[]) => Promise<void>;
}

function fileExtBadge(fileName?: string): string {
  if (!fileName) return "FILE";
  const dot = fileName.lastIndexOf(".");
  if (dot <= 0 || dot === fileName.length - 1) return "FILE";
  const ext = fileName.slice(dot + 1).toUpperCase().replace(/[^A-Z0-9]/g, "");
  return ext.slice(0, 5) || "FILE";
}

function formatSize(att: AttachmentItem): string {
  if (att.sizeName) return att.sizeName;
  const bytes = Number(att.size ?? 0);
  if (!bytes || Number.isNaN(bytes)) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function AttachmentsCard({
  cipher,
  canEdit,
  onUploadFiles,
  onDownload,
  onDeleteMany,
}: AttachmentsCardProps) {
  const attachments = cipher.attachments ?? [];
  const attachmentIds = attachments.map((a) => a.id).filter((id): id is string => Boolean(id));

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [dragOver, setDragOver] = useState(false);
  const [uploadingText, setUploadingText] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [doneId, setDoneId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const lastCheckedRef = useRef<string | null>(null);
  const dragDepthRef = useRef(0);
  const doneTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setSelectedIds(new Set());
    lastCheckedRef.current = null;
    setDragOver(false);
    dragDepthRef.current = 0;
  }, [cipher.id]);

  useEffect(() => () => {
    if (doneTimerRef.current) window.clearTimeout(doneTimerRef.current);
  }, []);

  if (!canEdit && attachments.length === 0) {
    return null;
  }

  const handleFiles = async (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0 || !canEdit) return;
    setUploadingText(
      files.length === 1
        ? `Encrypting "${files[0].name}"…`
        : `Encrypting ${files.length} files…`,
    );
    try {
      await onUploadFiles(cipher, files);
    } finally {
      setUploadingText(null);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  };

  const toggleSelect = (id: string, shiftKey: boolean) => {
    setSelectedIds((prev) =>
      applyRangeToggle(attachmentIds, prev, lastCheckedRef.current, id, shiftKey),
    );
    lastCheckedRef.current = id;
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === attachmentIds.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(attachmentIds));
    }
    lastCheckedRef.current = null;
  };

  const handleDownloadOne = async (att: AttachmentItem) => {
    if (!att.id) return;
    setBusyId(att.id);
    try {
      await onDownload(cipher, att);
      setDoneId(att.id);
      if (doneTimerRef.current) window.clearTimeout(doneTimerRef.current);
      doneTimerRef.current = window.setTimeout(() => setDoneId(null), 1400);
    } finally {
      setBusyId(null);
    }
  };

  const selectedItems = attachments.filter((a) => a.id && selectedIds.has(a.id));

  const handleBulkDownload = async () => {
    for (const att of selectedItems) {
      await handleDownloadOne(att);
    }
  };

  const handleBulkDelete = async () => {
    if (selectedItems.length === 0) return;
    await onDeleteMany(cipher, selectedItems);
    setSelectedIds(new Set());
    lastCheckedRef.current = null;
  };

  const onDragEnter = (e: DragEvent) => {
    if (!canEdit) return;
    e.preventDefault();
    dragDepthRef.current++;
    setDragOver(true);
  };

  const onDragOver = (e: DragEvent) => {
    if (!canEdit) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
  };

  const onDragLeave = (e: DragEvent) => {
    if (!canEdit) return;
    e.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragOver(false);
  };

  const onDrop = (e: DragEvent) => {
    if (!canEdit) return;
    e.preventDefault();
    dragDepthRef.current = 0;
    setDragOver(false);
    if (e.dataTransfer?.files?.length) {
      void handleFiles(e.dataTransfer.files);
    }
  };

  const allSelected = attachmentIds.length > 0 && selectedIds.size === attachmentIds.length;

  return (
    <div
      className={`card att-card ${dragOver ? "att-drag-over" : ""}`}
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <div className="card-header att-header">
        {selectedIds.size > 0 ? (
          <>
            <label className="att-select-all">
              <input
                type="checkbox"
                className="lw-checkbox"
                checked={allSelected}
                aria-label="Select all attachments"
                onChange={toggleSelectAll}
              />
              <span>{selectedIds.size} selected</span>
            </label>
            <div className="detail-actions">
              <button type="button" className="btn btn-sm" onClick={handleBulkDownload}>
                <IconDownload size={14} /> Download
              </button>
              {canEdit && (
                <button type="button" className="btn btn-sm btn-danger" onClick={handleBulkDelete}>
                  <IconTrash size={14} /> Delete
                </button>
              )}
              <button
                type="button"
                className="btn btn-icon btn-ghost btn-sm"
                title="Clear selection"
                aria-label="Clear attachment selection"
                onClick={() => {
                  setSelectedIds(new Set());
                  lastCheckedRef.current = null;
                }}
              >
                <IconX size={15} />
              </button>
            </div>
          </>
        ) : (
          <>
            <span className="att-title-wrap">
              <IconPaperclip size={14} />
              <span>Attachments{attachments.length > 0 ? ` (${attachments.length})` : ""}</span>
            </span>
            {canEdit && (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="sr-only"
                  aria-label="Upload attachment files"
                  onChange={(e) => {
                    const files = (e.target as HTMLInputElement).files;
                    if (files?.length) void handleFiles(files);
                  }}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={Boolean(uploadingText)}
                  onClick={() => fileInputRef.current?.click()}
                >
                  <IconUpload size={14} />
                  {uploadingText ? "Uploading…" : "Attach Files"}
                </button>
              </>
            )}
          </>
        )}
      </div>

      {uploadingText && (
        <div className="att-status">{uploadingText}</div>
      )}

      {attachments.length > 0 ? (
        <div className={`att-list ${selectedIds.size > 0 ? "selection-mode" : ""}`}>
          {attachments.map((att, idx) => {
            const id = att.id ?? `att-${idx}`;
            const isChecked = Boolean(att.id && selectedIds.has(att.id));
            const isBusy = busyId === att.id;
            const isDone = doneId === att.id;
            const ext = fileExtBadge(att.fileName);
            const sizeLabel = formatSize(att);

            return (
              <div
                key={id}
                className={`kv-row kv-row-copyable att-row ${isChecked ? "att-row-checked" : ""} ${isDone ? "kv-row-copied" : ""}`}
                title={`Click to download ${att.fileName || "attachment"}`}
                onClick={(e) => {
                  if ((e.target as HTMLElement | null)?.closest("button, input, label")) return;
                  void handleDownloadOne(att);
                }}
              >
                <div className="att-leading" onClick={(e) => e.stopPropagation()}>
                  {att.id && (
                    <input
                      type="checkbox"
                      className="lw-checkbox"
                      checked={isChecked}
                      aria-label={`Select ${att.fileName || "attachment"}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleSelect(att.id!, e.shiftKey);
                      }}
                      onChange={() => {}}
                    />
                  )}
                  <span className="att-ext-pill mono">{ext}</span>
                </div>

                <div className="kv-left">
                  <div className="kv-value">{att.fileName || "Untitled file"}</div>
                  {sizeLabel && <div className="kv-label">{sizeLabel}</div>}
                </div>

                <div className="kv-actions" onClick={(e) => e.stopPropagation()}>
                  <button
                    type="button"
                    className={`btn btn-icon ${isDone ? "btn-copied" : ""}`}
                    title={`Download ${att.fileName || "file"}`}
                    aria-label={`Download ${att.fileName || "file"}`}
                    disabled={isBusy}
                    onClick={() => void handleDownloadOne(att)}
                  >
                    {isDone ? <IconCheck size={18} /> : <IconDownload size={18} />}
                  </button>
                  {canEdit && (
                    <button
                      type="button"
                      className="btn btn-icon btn-danger"
                      title={`Delete ${att.fileName || "file"}`}
                      aria-label={`Delete ${att.fileName || "file"}`}
                      onClick={() => void onDeleteMany(cipher, [att])}
                    >
                      <IconTrash size={17} />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        canEdit && (
          <button
            type="button"
            className="att-dropzone"
            disabled={Boolean(uploadingText)}
            onClick={() => fileInputRef.current?.click()}
          >
            <IconUpload size={18} />
            <span>Drop files here or click to attach</span>
          </button>
        )
      )}

      {dragOver && attachments.length > 0 && (
        <div className="att-drop-overlay">
          <IconUpload size={20} />
          <span>Drop to encrypt & attach</span>
        </div>
      )}
    </div>
  );
}
