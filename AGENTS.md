# AGENTS.md — IPShield

Локальные правила и справка для ИИ-агентов, работающих с репозиторием **IPShield** (`ai-trafic-check`).

## О проекте

**IPShield** — десктопное приложение на Electron + TypeScript (macOS и Windows): умный Kill-Switch и сетевой экран, который привязывает приложения и домены к статическим VPN/Proxy IP-адресам. При несовпадении внешнего IP замораживает процессы (`SIGSTOP` / `NtSuspendProcess`) и блокирует домены через системный `hosts` + сброс DNS-кэша.

---

## Обязательное правило синхронизации документации

В репозитории поддерживается двуязычная документация:
- **`README.md`** — основная документация на **английском языке** (открывается по умолчанию на GitHub).
- **`README.ru.md`** — полное зеркало документации на **русском языке**.

**Правило:**
1. При **любом** обновлении `README.md` (новые функции, команды, архитектура, требования, скриншоты, бейджи, инструкции по установке) **обязательно** синхронно обнови `README.ru.md` с точным переводом и сохранением той же структуры разделов.
2. Если пользователь просит добавить или изменить что-то в описании проекта на русском языке, обнови **оба** файла: `README.md` (на английском) и `README.ru.md` (на русском), чтобы версии никогда не расходились.
3. Сохраняй в шапке обоих файлов взаимные ссылки-переключатели языка (`English | Русский`).
4. Если в проекте появятся другие пользовательские `.md`-файлы с локализацией, применяй к ним то же правило синхронизации EN ↔ RU.

---

## Структура проекта

- `src/main/` — системное ядро (Electron Main Process):
  - `main.ts` — точка входа, окно, трей, IPC-обработчики и оркестрация защиты.
  - `preload.ts` — безопасный IPC-мост (`window.ipshield`).
  - `ipMonitor.ts` — мониторинг внешнего IP с резервированием эндпоинтов.
  - `store.ts` — персистентное хранилище правил и привязок IP (`ipshield-config.json`).
  - `processGuard.ts` — поиск и заморозка/разморозка деревьев процессов ОС.
  - `domainFirewall.ts` — управление секцией `# >>> IPSHIELD START >>>` в файле `hosts` и сброс DNS.
  - `appScanner.ts` — сканирование установленных приложений.
  - `autoLaunch.ts` — кроссплатформенный автозапуск самого IPShield.
  - `startupGuard.ts` — детект и перенос системного автозапуска защищаемых приложений + управляемый запуск после проверки IP.
  - `systemUtils.ts` — общие системные утилиты Main-процесса (`getUserDataDir`, `getMacAppSearchDirs`, `flushUserDnsCache`).
  - `updater.ts` — проверка и установка обновлений с GitHub Releases.
- `src/renderer/` — UI-слой на **React 19 + Tailwind CSS v4 + `shadcn/ui`** (Radix UI Dialog Bottom Sheets, `sonner`, `lucide-react`):
  - `index.html`, `main.tsx`, `App.tsx`, `global.d.ts` — точка входа, корневой экран и IPC-типы.
  - `styles/globals.css`, `lib/utils.ts` — дизайн-токены (`@theme`), стили macOS dark glass и общие UI-утилиты.
  - `components/ui/` — переиспользуемые примитивы (`button`, `input`, `badge`, `checkbox`, `callout`, `switch`, `drawer`, `sonner`).
  - `components/` — экранные и переиспользуемые блоки (`AppHeader`, `UpdateBanner`, `IpStatusCard`, `RulesList`, `RuleStatusBadge`, `InlineEditableTitle`, `SelectionChecklist`).
  - `components/sheets/` — шторки (`AddRuleSheet`, `RuleInspectorSheet`, `QuickAllowIpSheet`, `IpListSheet`).
- `src/shared/` — общие константы, типы, расчёт статусов, пресеты, валидация и иконки (`constants.ts`, `types.ts`, `status.ts`, `presets.ts`, `validation.ts`, `brandIcons.ts`).
- `src/tests/` — автотесты Vitest (`ipshield.test.ts`).
- `scripts/` — вспомогательные скрипты (`launch.js`, `leak-probe.js`, `generate-icon.js`, `smoke-test.js`).
- `vite.preload.config.mts` — бандлинг `src/main/preload.ts` в самодостаточный `dist/main/preload.js` (CJS, external `electron`), обязательный для Electron `sandbox: true`.
- `vite.renderer.config.mts`, `tsconfig.renderer.json` — изолированная сборка React-рендерера в `dist/renderer/` (`base: './'`, `iife` без `type="module"`/`crossorigin` для Electron `file://`).
- `assets/` — иконки приложения и скриншоты для README.
- `install.sh` — однострочный установщик для macOS.
- `.github/workflows/ci-cd.yml` — CI/CD: прогон сборки и тестов на `main` и `prod`; сборка и публикация релизов на ветке `prod`.

---

## Основные команды

```bash
# Сборка Main (tsc) и React-рендерера (Vite) в dist/
npm run build

# Запуск приложения в режиме разработки
npm start
# (или npm run dev)

# Запуск автотестов (Vitest)
npm test

# Runtime smoke-тест реального Electron (sandboxed preload + React UI)
npm run test:smoke

# Тесты в watch-режиме
npm run test:watch

# Проверка на утечки
npm run probe

# Локальная сборка установщиков
npm run pack:mac   # macOS (.dmg, .zip — arm64 + x64)
npm run pack:win   # Windows (NSIS installer + Portable .exe)
```

---

## Правила архитектуры и переиспользования (DRY)

### 1. Границы слоёв и зависимости
- **`src/shared/`** — чистый кросс-слойный код (типы, константы, пресеты, валидация, расчёт статусов) без зависимостей от `electron`, Node-API (`fs`, `child_process`, `os`) и React.
- **`src/main/`** — системная логика и Electron Main Process; может импортировать только `src/main/*` и `src/shared/*`.
- **`src/renderer/`** — UI на React; общается с ядром строго через `window.ipshield` (`preload.ts`) и импортирует общие типы/логику через алиас `@shared/*` (не смешивать с относительными `../shared/*`).
- Не допускай циклических зависимостей и противоречий между слоями: если логика/настройка объявлена в `shared`/`store`, она должна реально использоваться оркестратором в `main`, а не дублироваться захардкоженными значениями.

### 2. Переиспользование UI-компонентов
- **Сначала проверь существующее:** перед созданием нового UI-элемента проверь `src/renderer/components/ui/` (`Button`, `Input`, `Badge`, `Checkbox`, `Drawer*`, `Toaster`) и общие компоненты в `src/renderer/components/`.
- **Расширяй вместо дублирования:** не верстай повторно сырые `<button>`, `<input>`, кастомные кнопки закрытия/назад, баннеры или чекбоксы с копипастой Tailwind-классов. Если нужного внешнего вида нет — добавь `variant`/`size` в существующий примитив `components/ui/` (через `cva`).
- **Выноси повторяющиеся паттерны (правило двух мест):** любой UI-блок, встречающийся в 2+ экранах/шторках (чек-лист выбора правил/IP с «Выбрать все / Убрать все», инлайн-переименование заголовка, шапка шторки с «Назад/Закрыть», статус-бейдж правила, алерт-баннер), должен быть выделен в единый переиспользуемый компонент.
- **Единые дизайн-токены:** общие цвета (например, акцент `#0a84ff`), радиусы и скроллбары должны жить в `src/renderer/styles/globals.css` или вариантах примитивов, а не копироваться строковыми значениями по компонентам.

### 3. Переиспользование кода, констант и утилит
- **Единый источник истины для констант:** любую константу, которая используется более чем в одном файле или пересекает границу слоёв (IPC-каналы `ipshield:*`, лимиты длин и коллекций, ключи пресетов, регулярные выражения, дефолтные метки и статусы), выноси в `src/shared/` и переиспользуй через импорт. Не хардкодь одни и те же числа, строки и regex в нескольких файлах.
- **Без копипасты бизнес-логики и валидации:** валидацию (IPv4, домены, deny-list процессов), нормализацию путей/имён и вычисление статусов защиты держи в одном месте (`src/shared/`), а не дублируй между `main`, `renderer` и отдельными модулями.
- **Общие системные утилиты в `src/main/`:** повторяющиеся операции Main-процесса (получение `userData`-директории, сброс DNS-кэша, пути приложений ОС, обёртки над `execFile` с обязательным `windowsHide: true` на Windows) выноси в общие утилиты внутри `src/main/`, чтобы поведение всех модулей оставалось согласованным.

---

## Правила разработки и проверки

- Main/Shared собираются через `tsc` (`tsconfig.json`, `strict: true`) в `dist/main/` и `dist/shared/`, после чего `preload.ts` бандлится через `vite build -c vite.preload.config.mts` в самодостаточный `dist/main/preload.js` (без относительных `require()` — требование `sandbox: true`); Renderer собирается через `tsc -p tsconfig.renderer.json && vite build -c vite.renderer.config.mts` в `dist/renderer/`.
- Не коммить артефакты сборки (`dist/`, `release/`), локальные данные (`.data/`) и `.DS_Store`.
- Ветка `main` — основная ветка разработки; релизные бинарники собираются и публикуются CI при пуше в ветку `prod` на основе версии из `package.json`.
- Перед завершением задач с изменениями кода обязательно запускай `npm run build`, `npm test` и `npm run test:smoke`, а перед ответом проверяй `git status` и `git diff`.
