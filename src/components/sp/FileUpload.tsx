import React, { useRef, useState } from 'react';
import { Upload, X, Replace } from 'lucide-react';
import { Button } from '../ui/Button';
import { cn } from '../../lib/utils';

interface FileUploadProps {
  file: File | null;
  previewUrl: string | null;
  onSelectFile: (file: File) => void;
  onRemoveFile: () => void;
  error?: string | null;
}

export function FileUpload({ file, previewUrl, onSelectFile, onRemoveFile, error }: FileUploadProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) onSelectFile(dropped);
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files?.[0];
    if (picked) onSelectFile(picked);
  };

  return (
    <div>
      <input
        ref={inputRef}
        id="sp-screenshot-upload"
        type="file"
        accept="image/png,image/jpeg,image/webp"
        onChange={handleChange}
        className="sr-only"
      />

      {!file || !previewUrl ? (
        <div
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={cn(
            'rounded-[10px] border border-dashed p-6 text-center transition-colors duration-150 cursor-pointer',
            dragging
              ? 'border-[var(--sp-brand)] bg-[var(--sp-brand-subtle)]'
              : error
              ? 'border-[var(--sp-high)] bg-[var(--sp-high-bg)]'
              : 'border-[var(--sp-border-strong)] bg-[var(--sp-bg-app)] hover:bg-[var(--sp-bg-secondary)]'
          )}
        >
          <Upload className="w-5 h-5 text-[var(--sp-text-secondary)] mx-auto mb-2" strokeWidth={1.75} aria-hidden="true" />
          <p className="text-[14px] font-medium text-[var(--sp-text-primary)]">
            Drop a screenshot here, or <span className="text-[var(--sp-brand)]">choose a file</span>
          </p>
          <p className="text-[12px] text-[var(--sp-text-muted)] mt-1">
            PNG, JPG, or WEBP up to 8 MB. Text and payment details visible in the image will be checked.
          </p>
        </div>
      ) : (
        <div className="rounded-[10px] border border-[var(--sp-border)] bg-[var(--sp-bg-app)] p-3 flex flex-col sm:flex-row sm:items-center gap-3 justify-between">
          <div className="flex items-center gap-3 min-w-0">
            <img
              src={previewUrl}
              alt="Selected screenshot preview"
              className="w-16 h-16 rounded-[6px] object-cover border border-[var(--sp-border)] bg-[var(--sp-bg-secondary)] flex-shrink-0"
            />
            <div className="min-w-0">
              <p className="text-[14px] font-medium text-[var(--sp-text-primary)] truncate">
                {file.name}
              </p>
              <p className="text-[12px] text-[var(--sp-text-muted)] tabular-nums mt-0.5">
                {(file.size / 1024).toFixed(1)} KB · {file.type || 'image'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-shrink-0">
            <Button
              variant="outline"
              size="sm"
              onClick={() => inputRef.current?.click()}
              icon={<Replace className="w-3.5 h-3.5" />}
            >
              Replace
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                if (inputRef.current) inputRef.current.value = '';
                onRemoveFile();
              }}
              icon={<X className="w-3.5 h-3.5" />}
            >
              Remove
            </Button>
          </div>
        </div>
      )}

      {error && (
        <p role="alert" className="text-[12px] font-medium text-[var(--sp-high-text)] mt-1.5">
          {error}
        </p>
      )}
    </div>
  );
}
