<div align="center">
  <img src="assets/icon.png" alt="IPShield Logo" width="96" height="96" />

  <h1>IPShield</h1>

  <p>
    🌐 <a href="README.md">English</a> | <strong>Русский</strong>
  </p>

  <p>
    <strong>Умный Kill-Switch и сетевой экран для AI-инструментов и десктопных приложений</strong><br />
    Строгий контроль доступа для <b>Claude Desktop</b>, <b>Claude Code CLI</b>, <b>OpenAI Codex</b>, <b>ChatGPT</b>, <b>Cursor</b>, <b>Perplexity</b>, <b>Gemini / Antigravity</b> и любых пользовательских программ и доменов по статическому IP-адресу.
  </p>

  <p>
    <a href="https://github.com/Ramzil11/IPShield/releases/latest"><img src="https://img.shields.io/github/v/release/Ramzil11/IPShield?label=Release&color=38BDF8&style=flat-square" alt="Latest Release" /></a>
    <a href="https://github.com/Ramzil11/IPShield/actions"><img src="https://img.shields.io/github/actions/workflow/status/Ramzil11/IPShield/ci-cd.yml?branch=prod&label=CI%2FCD&style=flat-square" alt="CI/CD Status" /></a>
    <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-0078D4?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Electron-44-47848F?style=flat-square&logo=electron&logoColor=white" alt="Electron" />
    <img src="https://img.shields.io/badge/TypeScript-7.0-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Ramzil11/IPShield/releases/latest">
      <img src="https://img.shields.io/badge/%E2%AC%87%20%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C%20IPShield-macOS%20(.dmg)%20%26%20Windows%20(.exe)-10B981?style=for-the-badge" alt="Скачать IPShield" />
    </a>
  </p>
</div>

---

## О приложении

При работе с зарубежными AI-сервисами и CLI-агентами (**Claude**, **Claude Code**, **Codex**, **ChatGPT**, **Cursor**) критически важно, чтобы запросы шли **только** с закреплённого статического VPN/Proxy IP-адреса. Случайное отключение VPN или переключение на другой узел во время работы может привести к блокировке аккаунта.

**IPShield** решает эту задачу автоматически в фоновом режиме:
- Вы привязываете свои статические IP-адреса к нужным приложениям и доменам (например, `VPN #1` — только для **Claude**, а `VPN #2` — только для **Codex**).
- Если текущий внешний IP не совпадает с разрешённым для конкретного правила, **IPShield** мгновенно **замораживает процессы приложения** (без закрытия окна и потери сессии) и **блокирует его домены** в системе.
- Как только вы подключаетесь к нужному статическому IP — доступ автоматически открывается.

### Ключевые возможности
- **Индивидуальная привязка IP к правилам**: разные статические IP можно закрепить за разными AI-инструментами.
- **Заморозка процессов без потери контекста**: вместо принудительного завершения (`kill`) процессы переводятся в состояние паузы (`SIGSTOP` на macOS / `NtSuspendProcess` на Windows) и продолжают работу с того же места после восстановления IP.
- **Блокировка доменов в браузере и API**: автоматическая фильтрация доменов (`claude.ai`, `api.anthropic.com`, `chatgpt.com`, `api.openai.com` и др.) на уровне ОС.
- **Удобный одноэкранный интерфейс (React + shadcn/ui)**: быстрый поиск приложений и готовых шаблонов в одно поле, отдельный пункт **«Веб-страница / Домен»**, стеклянные шторки для **«Списка IP»** и настройки правил, инлайн-переименование и безопасный режим по умолчанию (новое правило сразу встаёт на паузу до выбора разрешённых IP).
- **Индикатор в строке меню (Menu Bar / System Tray)**: иконка щита в трее меняет цвет (🟢 Активен / 🟡 Частично открыт / 🔴 Заблокировано) и показывает текущий внешний IP по клику.
- **Управляемый автозапуск приложений (Startup Guard)**: обнаруживает системный автозапуск защищаемых приложений (macOS «Объекты входа» / `LaunchAgents`, Windows реестр `Run` / папка `Startup`), который может запустить программу раньше VPN и IPShield, переносит его в IPShield в один клик и открывает приложение только после подтверждения разрешённого IP.
- **Кроссплатформенный автозапуск (macOS, Windows, Linux)**: автоматический старт самого IPShield при включении или перезагрузке компьютера с возможностью включения и отключения в один клик прямо из меню трея.
- **Встроенное автообновление**: проверка новых версий на GitHub Releases и обновление в один клик прямо из приложения.

---

## Установка

### macOS

#### Способ 1. В одну команду через Терминал (Рекомендуется)
Устанавливает последнюю версию в папку «Applications» и снимает системный карантин macOS Gatekeeper:
```bash
curl -fsSL https://raw.githubusercontent.com/Ramzil11/IPShield/main/install.sh | bash
```

#### Способ 2. Скачать вручную (.dmg)
1. Скачайте установочный образ со страницы **[Релизов](https://github.com/Ramzil11/IPShield/releases/latest)** под свой процессор:
   - **IPShield-arm64.dmg** — для Mac на чипах Apple Silicon (M1, M2, M3, M4)
   - **IPShield-x64.dmg** — для Mac на процессорах Intel  
   и перетащите `IPShield.app` в папку **«Applications»**.
2. Так как приложение не имеет платной подписки Apple Developer, macOS при первом запуске может показать ошибку *«Файл поврежден»* (*«is damaged»*). Чтобы разрешить запуск, выполните в Терминале:
   ```bash
   xattr -cr /Applications/IPShield.app
   ```

> [!TIP]
> При дальнейших обновлениях приложения повторные разрешения не потребуются — новые версии обновляются в один клик.

---

### Windows
Скачайте установщик **[IPShield-Setup-win-x64.exe](https://github.com/Ramzil11/IPShield/releases/latest)** (или портативную версию `IPShield-win-x64-portable.exe`).  
*(Если появится синий экран Windows SmartScreen, нажмите «Подробнее» → «Выполнить в любом случае»).*

---

## Скриншоты

<table>
  <tr>
    <td align="center" width="33%">
      <img src="assets/screenshots/main-overview.png" alt="Главный экран IPShield" />
      <br />
      <sub><b>Главный экран</b><br />Текущий IP и статус каждого правила в реальном времени</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/rule-editor.png" alt="Инспектор правила" />
      <br />
      <sub><b>Инспектор правила</b><br />Выбор разрешённых IP, запуск после проверки IP и защищаемые цели</sub>
    </td>
    <td align="center" width="33%">
      <img src="assets/screenshots/ips-matrix.png" alt="Список разрешённых IP-адресов" />
      <br />
      <sub><b>Список IP и привязка</b><br />Статические VPN IP с иконками привязанных правил и ручным добавлением</sub>
    </td>
  </tr>
</table>

---

## Верхнеуровневая архитектура

Приложение разделено на изолированный UI-слой (**Renderer**) и системное ядро (**Main Process**), которое непрерывно сверяет текущий внешний IP с матрицей правил и управляет заморозкой процессов, фильтрацией доменов и безопасным запуском приложений после проверки IP:

```mermaid
flowchart TD
    subgraph UI["Renderer Process (Окно управления на React 19 + shadcn/ui и Трей)"]
        A["Главный экран и карточка IP"]
        B["Шторки добавления (Приложения / Веб-страница) и инспектор правила"]
        C["Шторка «Список IP»"]
    end

    subgraph Core["Main Process (Системное ядро IPShield)"]
        D["IP Monitor (Проверка внешнего IP с резервированием)"]
        E["Store (Хранилище правил и привязок IP)"]
        F{"Сверка: Текущий IP разрешён для правила?"}
        G["Контур 1: Process Guard"]
        H["Контур 2: Domain Firewall"]
        I["Контур 3: Startup Guard"]
    end

    UI <-->|"IPC Bridge (window.ipshield)"| Core
    D --> F
    E --> F
    F -->|"Нет (Блок)"| G
    F -->|"Нет (Блок)"| H
    F -->|"Да (Открыт)"| G
    F -->|"Да (Открыт)"| H
    F -->|"Да (Запуск, если включён)"| I

    G -->|"SIGSTOP / SIGCONT (macOS)\nNtSuspend / NtResume (Windows)"| OS_PROC["Деревья процессов (App & CLI)"]
    H -->|"Изолированный блок в hosts + сброс DNS"| OS_NET["Сетевой стек ОС и браузеры"]
    I -->|"Аудит автозапуска ОС + безопасный старт"| OS_BOOT["Защищаемые приложения при старте"]
```

1. **IP Monitor (`src/main/ipMonitor.ts`)** — опрашивает пул независимых IP-эндпоинтов с коротким таймаутом и мгновенно фиксирует смену внешнего IP-адреса.
2. **Store (`src/main/store.ts`)** — локальное персистентное хранилище (`ipshield-config.json` в системной директории `userData`), связывающее правила (`appPaths`, `processes`, `domains`) со списком разрешённых IP.
3. **Process Guard (`src/main/processGuard.ts`)** — сканирует таблицу процессов ОС, находит основные процессы и дочерние деревья по путям бандлов и CLI-аргументам и замораживает/размораживает их при смене статуса правила.
4. **Domain Firewall (`src/main/domainFirewall.ts`)** — управляет секцией `# >>> IPSHIELD START >>>` в системном файле `hosts` (с однократной выдачей ACL-прав без повторных запросов пароля) и сбрасывает системный DNS-кэш.
5. **Startup Guard (`src/main/startupGuard.ts`)** — проверяет записи системного автозапуска (macOS «Объекты входа» и `LaunchAgents`, Windows реестр `Run` и папка `Startup`) для защищаемых приложений, переносит их под управление IPShield и автоматически запускает выбранные программы только после подключения разрешённого IP.

---

## Системные требования

- **Операционная система**:
  - **macOS** 12.0 (Monterey) и выше (Apple Silicon `arm64` / Intel `x64`)
  - **Windows** 10 / 11 (`x64`)
- **Для сборки из исходного кода**:
  - **Node.js** `>= 22.x`
  - **npm** `>= 10.x`

---

## Для разработчиков: сборка из исходного кода

### 1. Клонирование и установка зависимостей
```bash
git clone https://github.com/Ramzil11/IPShield.git
cd IPShield
npm install
```

### 2. Запуск приложения в режиме разработки
```bash
npm start
```

### 3. Запуск автоматических тестов (Vitest)
```bash
npm test
```

### 4. Локальная сборка установочного пакета (`.dmg` / `.exe`)
```bash
# Сборка для macOS (.dmg и .zip)
npm run pack:mac

# Сборка для Windows (NSIS installer и Portable .exe)
npm run pack:win
```

---

## Лицензия

Проект распространяется с открытым исходным кодом под лицензией **[MIT License](LICENSE)**.
