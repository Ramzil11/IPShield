import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Globe } from 'lucide-react';
import { toast } from 'sonner';
import type { DetectedAppItem, RuntimeSnapshot } from '@shared/types';
import { AppHeader } from '@/components/AppHeader';
import { UpdateBanner } from '@/components/UpdateBanner';
import { IpStatusCard } from '@/components/IpStatusCard';
import { RulesList } from '@/components/RulesList';
import { AddRuleSheet } from '@/components/sheets/AddRuleSheet';
import { RuleInspectorSheet } from '@/components/sheets/RuleInspectorSheet';
import { QuickAllowIpSheet } from '@/components/sheets/QuickAllowIpSheet';
import { IpListSheet, type IpSheetView } from '@/components/sheets/IpListSheet';
import { Button } from '@/components/ui/button';
import { Callout } from '@/components/ui/callout';
import { Toaster } from '@/components/ui/sonner';

export function App() {
  const [snapshot, setSnapshot] = useState<RuntimeSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [detectedApps, setDetectedApps] = useState<DetectedAppItem[]>([]);
  const [loadingApps, setLoadingApps] = useState(false);

  const [addSheetOpen, setAddSheetOpen] = useState(false);
  const [inspectRuleId, setInspectRuleId] = useState<string | null>(null);
  const [quickAllowOpen, setQuickAllowOpen] = useState(false);
  const [ipSheetView, setIpSheetView] = useState<IpSheetView>({ mode: 'closed' });

  const ensureAppsScanned = useCallback(async () => {
    if (detectedApps.length > 0 || loadingApps) return;
    setLoadingApps(true);
    try {
      const apps = await window.ipshield.scanApps();
      setDetectedApps(apps);
    } catch {
      toast.error('Не удалось просканировать приложения');
    } finally {
      setLoadingApps(false);
    }
  }, [detectedApps.length, loadingApps]);

  const loadInitialSnapshot = useCallback(() => {
    setLoadError(null);
    if (!window.ipshield) {
      setLoadError('Не удалось подключиться к ядру IPShield (preload bridge недоступен)');
      return () => {};
    }
    let receivedLiveUpdate = false;
    const unsubscribe = window.ipshield.onSnapshotUpdate(nextSnap => {
      receivedLiveUpdate = true;
      setLoadError(null);
      setSnapshot(nextSnap);
    });

    void window.ipshield
      .getSnapshot()
      .then(initial => {
        if (!receivedLiveUpdate) {
          setSnapshot(initial);
        }
      })
      .catch(() => {
        if (!receivedLiveUpdate) {
          setLoadError('Не удалось подключиться к ядру IPShield');
        }
      });

    return unsubscribe;
  }, []);

  useEffect(() => {
    const unsubscribe = loadInitialSnapshot();
    return () => {
      unsubscribe();
    };
  }, [loadInitialSnapshot]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setInspectRuleId(null);
        setQuickAllowOpen(false);
        setIpSheetView({ mode: 'closed' });
        setAddSheetOpen(true);
        void ensureAppsScanned();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [ensureAppsScanned]);

  const handleOpenAdd = () => {
    setInspectRuleId(null);
    setQuickAllowOpen(false);
    setIpSheetView({ mode: 'closed' });
    setAddSheetOpen(true);
    void ensureAppsScanned();
  };

  const handleOpenIps = () => {
    setAddSheetOpen(false);
    setInspectRuleId(null);
    setQuickAllowOpen(false);
    setIpSheetView(prev => (prev.mode === 'closed' ? { mode: 'list' } : { mode: 'closed' }));
  };

  const handleOpenIpDetail = (ip: string) => {
    setAddSheetOpen(false);
    setInspectRuleId(null);
    setQuickAllowOpen(false);
    setIpSheetView({ mode: 'detail', ip });
  };

  const handleOpenQuickAllow = () => {
    setAddSheetOpen(false);
    setInspectRuleId(null);
    setIpSheetView({ mode: 'closed' });
    setQuickAllowOpen(true);
  };

  const handleRuleCreated = (ruleId: string, hasIps: boolean, ruleName: string) => {
    setAddSheetOpen(false);
    if (hasIps) {
      setInspectRuleId(ruleId);
      toast(`${ruleName} на паузе — выберите разрешённые IP`);
    } else {
      toast(`${ruleName} на паузе — добавьте IP, чтобы открыть доступ`);
    }
  };

  if (loadError && !snapshot) {
    return (
      <div className="app-shell flex h-screen flex-col items-center justify-center gap-3 px-6 text-center">
        <AlertTriangle className="size-6 text-rose-400" />
        <p className="text-[13px] text-white/80">{loadError}</p>
        <Button
          size="sm"
          onClick={() => {
            if (!window.ipshield) {
              toast.error('Preload-мост недоступен — перезапустите приложение');
              return;
            }
            void window.ipshield
              .getSnapshot()
              .then(setSnapshot)
              .catch(() => toast.error('Повтор не удался'));
          }}
        >
          Повторить
        </Button>
        <Toaster />
      </div>
    );
  }

  if (!snapshot) {
    return (
      <div className="app-shell flex h-screen flex-col items-center justify-center text-[13px] text-white/50">
        Загрузка IPShield...
      </div>
    );
  }

  const inspectedRule =
    inspectRuleId ? snapshot.rules.find(r => r.id === inspectRuleId) ?? null : null;
  const hasDomainRules = snapshot.rules.some(r => r.domains.length > 0);
  const showElevationBanner = hasDomainRules && !snapshot.firewallElevated;
  const guardError =
    snapshot.processGuardError ||
    (snapshot.firewallElevated ? snapshot.firewallError : null);

  return (
    <div className="app-shell flex h-screen flex-col overflow-hidden">
      <AppHeader
        ipsCount={snapshot.ips.length}
        ipSheetOpen={ipSheetView.mode !== 'closed'}
        onOpenIps={handleOpenIps}
      />

      <main className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-4 pt-3.5 pb-5">
        <UpdateBanner
          update={snapshot.update}
          onOpenRelease={() =>
            void window.ipshield.openReleaseUrl().catch(() => {
              toast.error('Не удалось открыть страницу релиза');
            })
          }
          onStartUpdate={() =>
            void window.ipshield
              .startUpdate()
              .then(setSnapshot)
              .catch(() => toast.error('Не удалось запустить скачивание'))
          }
          onApplyUpdate={() => window.ipshield.applyUpdate()}
          onDismiss={() =>
            void window.ipshield
              .dismissUpdate()
              .then(setSnapshot)
              .catch(() => toast.error('Не удалось скрыть уведомление'))
          }
        />

        <IpStatusCard
          snapshot={snapshot}
          onRefreshIp={() =>
            void window.ipshield
              .refreshIp()
              .then(setSnapshot)
              .catch(() => toast.error('Не удалось проверить IP'))
          }
          onOpenQuickAllow={handleOpenQuickAllow}
          onOpenIpDetail={handleOpenIpDetail}
        />

        {showElevationBanner && (
          <Callout variant="info" layout="row">
            <div className="flex min-w-0 items-center gap-2">
              <Globe className="size-3.5 shrink-0 text-sky-400" />
              <span>Включить сетевой фильтр доменов в браузере</span>
            </div>
            <Button
              size="xs"
              onClick={() =>
                void window.ipshield
                  .enableFirewallAccess()
                  .then(setSnapshot)
                  .catch(() => toast.error('Не удалось получить доступ к hosts'))
              }
              className="shrink-0"
            >
              Разрешить
            </Button>
          </Callout>
        )}

        {guardError && (
          <Callout variant="danger" layout="inline" className="px-3">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-rose-400" />
            <span>{guardError}</span>
          </Callout>
        )}

        <RulesList
          rules={snapshot.rules}
          ips={snapshot.ips}
          ruleStatuses={snapshot.ruleStatuses}
          onOpenAdd={handleOpenAdd}
          onSelectRule={ruleId => {
            setAddSheetOpen(false);
            setQuickAllowOpen(false);
            setIpSheetView({ mode: 'closed' });
            setInspectRuleId(ruleId);
          }}
        />
      </main>

      <AddRuleSheet
        open={addSheetOpen}
        onOpenChange={setAddSheetOpen}
        snapshot={snapshot}
        detectedApps={detectedApps}
        loadingApps={loadingApps}
        onSnapshotChange={setSnapshot}
        onRuleCreated={handleRuleCreated}
      />

      <RuleInspectorSheet
        rule={inspectedRule}
        snapshot={snapshot}
        onClose={() => setInspectRuleId(null)}
        onSnapshotChange={setSnapshot}
      />

      <QuickAllowIpSheet
        open={quickAllowOpen}
        onOpenChange={setQuickAllowOpen}
        snapshot={snapshot}
        onSnapshotChange={setSnapshot}
      />

      <IpListSheet
        view={ipSheetView}
        onViewChange={setIpSheetView}
        snapshot={snapshot}
        onSnapshotChange={setSnapshot}
      />

      <Toaster />
    </div>
  );
}
