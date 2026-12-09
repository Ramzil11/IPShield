import { useEffect, useRef, useState } from 'react';
import { DrawerTitle } from '@/components/ui/drawer';
import { Input } from '@/components/ui/input';

interface InlineEditableTitleProps {
  value: string;
  maxLength: number;
  disabled?: boolean;
  /** Controlled editing state so parent DrawerContent can intercept Escape while editing */
  editing: boolean;
  onEditingChange: (editing: boolean) => void;
  onSave: (nextValue: string) => Promise<void> | void;
}

export function InlineEditableTitle({
  value,
  maxLength,
  disabled = false,
  editing,
  onEditingChange,
  onSave
}: InlineEditableTitleProps) {
  const [draft, setDraft] = useState(value);
  const inputRef = useRef<HTMLInputElement>(null);
  const cancelBlurRef = useRef(false);

  useEffect(() => {
    if (!editing) {
      setDraft(value);
    }
  }, [value, editing]);

  useEffect(() => {
    if (!editing) return;
    const timer = setTimeout(() => {
      inputRef.current?.focus();
      inputRef.current?.select();
    }, 20);
    return () => clearTimeout(timer);
  }, [editing]);

  const cancel = () => {
    cancelBlurRef.current = true;
    onEditingChange(false);
    setDraft(value);
  };

  const commit = async () => {
    if (cancelBlurRef.current) {
      cancelBlurRef.current = false;
      return;
    }
    if (disabled) return;
    const nextValue = draft.trim().slice(0, maxLength);
    if (!nextValue || nextValue === value) {
      onEditingChange(false);
      setDraft(value);
      return;
    }
    await onSave(nextValue);
  };

  if (editing) {
    return (
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <Input
          ref={inputRef}
          maxLength={maxLength}
          value={draft}
          onChange={e => setDraft(e.target.value)}
          onBlur={() => void commit()}
          onKeyDown={e => {
            if (e.key === 'Enter') {
              e.preventDefault();
              void commit();
            } else if (e.key === 'Escape') {
              e.preventDefault();
              e.stopPropagation();
              cancel();
            }
          }}
          className="h-7 px-2.5 text-[13.5px] font-semibold"
        />
        <span className="shrink-0 font-mono text-[10.5px] text-white/40">
          {draft.length}/{maxLength}
        </span>
      </div>
    );
  }

  return (
    <DrawerTitle
      onClick={() => {
        cancelBlurRef.current = false;
        setDraft(value);
        onEditingChange(true);
      }}
      className="cursor-text border-b border-dashed border-white/30 pb-0.5 transition-colors hover:border-white/75 hover:text-white"
      title="Нажмите на название, чтобы изменить"
    >
      {value}
    </DrawerTitle>
  );
}
