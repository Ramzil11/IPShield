import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronRight, Globe, Plus, Search, Terminal, X } from 'lucide-react';
import { toast } from 'sonner';
import type { DetectedAppItem, RuntimeSnapshot, ShieldRule } from '@shared/types';
import { BRAND_ICONS } from '@shared/brandIcons';
import { LIMITS } from '@shared/constants';
import { isDeniedSystemProcess, parseDomainInput } from '@shared/validation';
import {
  Drawer,
  DrawerBackButton,
  DrawerCloseButton,
  DrawerContent,
  DrawerHeader,
  DrawerTitle
} from '@/components/ui/drawer';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  getDetectedItemDisplayName,
  getRuleCategoryLabel,
  getRuleIconUrl,
  isDetectedItemAlreadyAdded
} from '@/lib/utils';

interface AddRuleSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  snapshot: RuntimeSnapshot;
  detectedApps: DetectedAppItem[];
  loadingApps: boolean;
  onSnapshotChange: (snap: RuntimeSnapshot) => void;
  onRuleCreated: (ruleId: string, hasIps: boolean, ruleName: string) => void;
}

export function AddRuleSheet({
  open,
  onOpenChange,
  snapshot,
  detectedApps,
  loadingApps,
  onSnapshotChange,
  onRuleCreated
}: AddRuleSheetProps) {
  const [subView, setSubView] = useState<'apps' | 'domain'>('apps');
  const [query, setQuery] = useState('');
  const [customError, setCustomError] = useState<string | null>(null);
  const [domainName, setDomainName] = useState('');
  const [domainHost, setDomainHost] = useState('');
  const [domainError, setDomainError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const searchInputRef = useRef<HTMLInputElement>(null);
  const domainNameRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setSubView('apps');
      setQuery('');
      setCustomError(null);
      setDomainName('');
      setDomainHost('');
      setDomainError(null);
      setSubmitting(false);
    }
  }, [open]);

  useEffect(() => {
    if (!open || subView !== 'domain') return;
    domainNameRef.current?.focus();
  }, [open, subView]);

  const deferredQuery = useDeferredValue(query);
  const trimmedQuery = deferredQuery.trim();
  const queryLower = trimmedQuery.toLowerCase();
  const queryDomains = useMemo(
    () => (trimmedQuery ? parseDomainInput(trimmedQuery) : null),
    [trimmedQuery]
  );

  const filteredApps = useMemo(() => {
    if (!queryLower) return detectedApps;
    return detectedApps.filter(
      item =>
        item.name.toLowerCase().includes(queryLower) ||
        item.subtitle.toLowerCase().includes(queryLower) ||
        item.processes.some(p => p.toLowerCase().includes(queryLower)) ||
        item.domains.some(d => d.toLowerCase().includes(queryLower))
    );
  }, [detectedApps, queryLower]);

  const showDomainEntry =
    !queryLower ||
    'веб-страница домен веб-сайт сайт страница domain website'.includes(queryLower) ||
    Boolean(queryDomains);

  const showCustomProcessRow =
    Boolean(trimmedQuery) &&
    !queryDomains &&
    !filteredApps.some(item => item.name.toLowerCase() === queryLower);

  const createRuleAndNotify = async (payload: Omit<ShieldRule, 'id'>) => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const prevIds = new Set(snapshot.rules.map(r => r.id));
      const next = await window.ipshield.addRule(payload);
      onSnapshotChange(next);
      const created = next.rules.find(r => !prevIds.has(r.id));
      if (created) {
        onRuleCreated(created.id, next.ips.length > 0, created.name);
      } else {
        toast.error('Правило не было создано');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось добавить правило';
      toast.error(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleAddDetected = async (item: DetectedAppItem) => {
    const cleanName = getDetectedItemDisplayName(item);
    if (isDetectedItemAlreadyAdded(item, snapshot.rules)) {
      toast(`«${cleanName}» уже в списке`);
      return;
    }

    await createRuleAndNotify({
      name: cleanName,
      type: item.isPreset ? 'preset' : 'app',
      presetKey: item.presetKey,
      iconDataUrl: item.iconDataUrl,
      appPaths: [...item.appPaths],
      processes: [...item.processes],
      domains: [...item.domains]
    });
  };

  const handleAddCustomProcess = async () => {
    if (!trimmedQuery || submitting) return;
    const normalizedTarget = trimmedQuery.replace(/[/\\]+$/, '');
    if (isDeniedSystemProcess(normalizedTarget)) {
      setCustomError(`Системный процесс или путь «${trimmedQuery}» защищён от заморозки`);
      return;
    }

    const targetLower = normalizedTarget.toLowerCase();
    const duplicate = snapshot.rules.some(
      r =>
        r.appPaths.some(p => p.toLowerCase() === targetLower) ||
        r.processes.some(p => p.toLowerCase() === targetLower)
    );
    if (duplicate) {
      setCustomError(`«${normalizedTarget}» уже добавлено в список правил`);
      return;
    }
    setCustomError(null);

    const isPath =
      normalizedTarget.startsWith('/') ||
      normalizedTarget.includes(':\\') ||
      normalizedTarget.toLowerCase().endsWith('.app');

    const fallbackName = normalizedTarget
      .replace(/^.*[\\/]/, '')
      .replace(/\.(app|exe)$/i, '');

    await createRuleAndNotify({
      name: fallbackName || normalizedTarget,
      type: 'app',
      presetKey: null,
      iconDataUrl: BRAND_ICONS.app,
      appPaths: isPath ? [normalizedTarget] : [],
      processes: isPath ? [] : [normalizedTarget],
      domains: []
    });
  };

  const handleOpenDomainSubView = () => {
    setDomainHost(queryDomains ? queryDomains.join(', ') : '');
    setDomainName('');
    setDomainError(null);
    setSubView('domain');
  };

  const handleSubmitDomain = async () => {
    if (submitting) return;
    const domains = parseDomainInput(domainHost);
    if (!domains) {
      setDomainError('Введите корректный домен, напр. crm.company.ru');
      return;
    }

    const sortedNew = [...domains].sort().join(',');
    const duplicate = snapshot.rules.some(
      r =>
        r.type === 'domain' &&
        r.domains.length === domains.length &&
        [...r.domains].sort().join(',') === sortedNew
    );
    if (duplicate) {
      setDomainError('Правило с таким набором доменов уже существует');
      return;
    }
    setDomainError(null);

    const title =
      domainName.trim() ||
      (domains.length === 1 ? domains[0] : `${domains[0]} (+${domains.length - 1})`);

    await createRuleAndNotify({
      name: title,
      type: 'domain',
      presetKey: null,
      iconDataUrl: BRAND_ICONS.domain,
      appPaths: [],
      processes: [],
      domains
    });
  };

  return (
    <Drawer open={open} onOpenChange={onOpenChange}>
      <DrawerContent
        onOpenAutoFocus={e => {
          e.preventDefault();
          searchInputRef.current?.focus();
        }}
      >
        {subView === 'apps' ? (
          <>
            <DrawerHeader>
              <DrawerTitle>Добавить приложение</DrawerTitle>
              <DrawerCloseButton onClick={() => onOpenChange(false)} />
            </DrawerHeader>

            <div className="relative mb-2.5 shrink-0">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-white/45" />
              <Input
                ref={searchInputRef}
                value={query}
                onChange={e => {
                  setQuery(e.target.value);
                  setCustomError(null);
                }}
                placeholder="Поиск приложения..."
                className="pr-8 pl-8"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => {
                    setQuery('');
                    setCustomError(null);
                    searchInputRef.current?.focus();
                  }}
                  className="absolute top-1/2 right-2.5 flex size-4.5 -translate-y-1/2 cursor-pointer items-center justify-center rounded-full bg-white/15 text-white/80 hover:bg-white/25"
                >
                  <X className="size-3" />
                </button>
              )}
            </div>

            {customError && (
              <div className="mb-2 shrink-0 text-[11.5px] font-medium text-rose-400">
                {customError}
              </div>
            )}

            <div className="thin-scroll flex min-h-0 max-h-[340px] flex-1 flex-col gap-1 overflow-y-auto pr-0.5">
              {showDomainEntry && (
                <button
                  type="button"
                  onClick={handleOpenDomainSubView}
                  className="mb-1 flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[11px] border border-sky-400/30 bg-gradient-to-br from-sky-400/14 to-accent/6 px-2.5 py-2 text-left transition-colors hover:bg-sky-400/20"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <div className="flex size-7 shrink-0 items-center justify-center rounded-[7px] bg-slate-900 text-sky-400 ring-1 ring-sky-400/30">
                      <Globe className="size-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="truncate text-[13px] font-semibold text-white">
                        {queryDomains
                          ? `Веб-страница / Домен «${queryDomains[0]}»`
                          : 'Веб-страница / Домен'}
                      </div>
                      <div className="truncate text-[11px] text-white/60">
                        Указать название и адрес сайта для блокировки в браузере
                      </div>
                    </div>
                  </div>
                  <ChevronRight className="size-4 shrink-0 text-sky-300" />
                </button>
              )}

              {loadingApps && detectedApps.length === 0 ? (
                <div className="py-6 text-center text-[12px] text-white/45">
                  Сканирование приложений...
                </div>
              ) : (
                <>
                  {filteredApps.length > 0 && (
                    <div className="px-1.5 pt-1 pb-0.5 text-[10.5px] font-bold tracking-[0.05em] text-white/40 uppercase">
                      {trimmedQuery ? 'Найденные приложения' : 'Приложения на компьютере'}
                    </div>
                  )}

                  {filteredApps.map(item => {
                    const exists = isDetectedItemAlreadyAdded(item, snapshot.rules);
                    const displayName = getDetectedItemDisplayName(item);

                    return (
                      <button
                        key={item.id}
                        type="button"
                        disabled={submitting}
                        onClick={() => void handleAddDetected(item)}
                        className="flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[10px] px-2.5 py-2 text-left transition-colors hover:bg-white/[0.075] disabled:opacity-50"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <img
                            src={getRuleIconUrl(item)}
                            alt={displayName}
                            decoding="async"
                            loading="lazy"
                            className="size-7 shrink-0 rounded-[7px] object-cover"
                          />
                          <div className="min-w-0">
                            <div className="truncate text-[13px] font-semibold text-white">
                              {displayName}
                            </div>
                            <div className="truncate text-[11px] text-white/60">
                              {getRuleCategoryLabel(item)}
                            </div>
                          </div>
                        </div>

                        {exists ? (
                          <Badge variant="active" className="shrink-0">
                            Добавлено
                          </Badge>
                        ) : (
                          <Badge variant="sky" className="shrink-0">
                            ＋ Добавить
                          </Badge>
                        )}
                      </button>
                    );
                  })}

                  {showCustomProcessRow && (
                    <>
                      <div className="px-1.5 pt-2 pb-0.5 text-[10.5px] font-bold tracking-[0.05em] text-white/40 uppercase">
                        Не найдено в списке — добавить своё
                      </div>
                      <button
                        type="button"
                        disabled={submitting}
                        onClick={() => void handleAddCustomProcess()}
                        className="flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[10px] px-2.5 py-2 text-left transition-colors hover:bg-white/[0.075] disabled:opacity-50"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <div className="flex size-7 shrink-0 items-center justify-center rounded-[7px] bg-purple-950 text-purple-300 ring-1 ring-purple-400/30">
                            <Terminal className="size-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="truncate text-[13px] font-semibold text-white">
                              Добавить «{trimmedQuery}»
                            </div>
                            <div className="truncate text-[11px] text-white/60">
                              Приложение
                            </div>
                          </div>
                        </div>
                        <Badge variant="purple" className="shrink-0">
                          ＋ Своё
                        </Badge>
                      </button>
                    </>
                  )}
                </>
              )}
            </div>
          </>
        ) : (
          <>
            <DrawerHeader>
              <div className="flex min-w-0 items-center gap-1.5">
                <DrawerBackButton onClick={() => setSubView('apps')} />
                <div className="flex size-5 shrink-0 items-center justify-center rounded-[5px] bg-slate-900 text-sky-400">
                  <Globe className="size-3.5" />
                </div>
                <DrawerTitle>Веб-страница / Домен</DrawerTitle>
              </div>
              <DrawerCloseButton onClick={() => onOpenChange(false)} />
            </DrawerHeader>

            <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="domain-rule-name"
                  className="text-[11.5px] font-semibold text-white/65"
                >
                  Название
                </label>
                <Input
                  id="domain-rule-name"
                  ref={domainNameRef}
                  maxLength={LIMITS.RULE_NAME_MAX_LENGTH}
                  value={domainName}
                  onChange={e => setDomainName(e.target.value)}
                  placeholder="Напр. Корп. админка"
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="domain-rule-hosts"
                  className="text-[11.5px] font-semibold text-white/65"
                >
                  Домен (или несколько через запятую)
                </label>
                <Input
                  id="domain-rule-hosts"
                  value={domainHost}
                  onChange={e => {
                    setDomainHost(e.target.value);
                    setDomainError(null);
                  }}
                  onKeyDown={e => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleSubmitDomain();
                    }
                  }}
                  placeholder="crm.company.ru"
                  className="font-mono"
                />
                {domainError && (
                  <span className="text-[11.5px] font-medium text-rose-400">
                    {domainError}
                  </span>
                )}
              </div>
            </div>

            <div className="mt-3 shrink-0">
              <Button
                size="lg"
                disabled={submitting}
                onClick={() => void handleSubmitDomain()}
                className="w-full"
              >
                <Plus className="size-4" />
                <span>Добавить домен</span>
              </Button>
            </div>
          </>
        )}
      </DrawerContent>
    </Drawer>
  );
}
