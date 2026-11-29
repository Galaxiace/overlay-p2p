# Руководство пользователя

Проект рассчитан на Windows 11 и Python 3.13 x64. Команды ниже выполняются в PowerShell из корневой папки проекта `C:\PyCharm\overlay_p2p_coursework_scaffold`. Переименование папки не требуется.

## Установка с нуля

После распаковки откройте корень проекта в PyCharm и в терминале выполните:

```powershell
py -3.13 -m venv .venv
.\run.bat -m pip install --upgrade pip
.\run.bat -m pip install -r requirements-dev.txt
```

`run.bat` сам использует `.\.venv\Scripts\python.exe` и переключается в корень проекта. Поэтому команды можно запускать без активации venv и без повторного указания абсолютного пути.

## Проверка установки

```powershell
.\run.bat -c "import sys, cryptography; print(sys.executable); print('cryptography', cryptography.__version__)"
.\run.bat -m compileall -q src tests peer_demo.py lookup_experiment.py tunnel_experiment.py scale_experiment.py file_transfer_experiment.py stage8_experiment.py analyze_stage8.py scripts\check_docs.py
.\run.bat -m ruff check .
.\run.bat -m ruff format --check .
.\run.bat -m pytest -q
```

## Приёмочный сценарий

Команда ниже создаёт локальную тестовую сеть и новый каталог результатов. Вручную запускать отдельные узлы в дополнительных окнах не нужно:

```powershell
.\run.bat stage8_experiment.py --output-dir results\stage8 --state-dir .state\stage8 --seed 8012026 --repeats 5
.\run.bat analyze_stage8.py --input-dir results\stage8\raw --output-dir results\stage8\analysis
```

Ожидаемые количества в `results\stage8\raw\series.json`: минимум пять независимых прогонов; не менее 30 поисков, 5 отказов хранителя, 5 отказов relay и 30 успешных доставок. В текущем сценарии собираются 10 проверок готовности, 300 поисков, 10 отказов хранителя, 5 отказов relay и 30 доставок.

Проверьте файлы результатов:

```powershell
Get-Content -Encoding UTF8 .\results\stage8\raw\manifest.json
Get-Content -Encoding UTF8 .\results\stage8\raw\series.json
Get-Content -Encoding UTF8 .\results\stage8\analysis\analysis_summary.json
Import-Csv .\results\stage8\analysis\statistics.csv | Format-Table
```

`raw` содержит исходные машинные данные и журналы повторов. Анализатор пишет производные таблицы, SVG-график и черновик интерпретации в `analysis`; он не изменяет файлы `raw`.

## Основные команды стенда

### Запуск узла и проверка PING

В одном PowerShell:

```powershell
.\run.bat peer_demo.py server --host 127.0.0.1 --port 9400 --state-dir .state\manual-server
```

В другом PowerShell из той же папки:

```powershell
.\run.bat peer_demo.py ping --host 127.0.0.1 --port 9400 --message "Проверка" --state-dir .state\manual-client
```

### Проверка многошагового поиска

Откройте отдельные терминалы для узлов и запустите их в порядке node0, node1, node2:

```powershell
.\run.bat peer_demo.py node --port 9000 --state-dir .state\node0
.\run.bat peer_demo.py node --port 9001 --state-dir .state\node1 --bootstrap 127.0.0.1:9000
.\run.bat peer_demo.py node --port 9002 --state-dir .state\node2 --bootstrap 127.0.0.1:9001
```

Скопируйте полный NodeID node0 из первого терминала, затем выполните в четвёртом окне:

```powershell
.\run.bat peer_demo.py find-node --host 127.0.0.1 --port 9002 --target "ВСТАВЬТЕ_NODEID_NODE0" --state-dir .state\find-client
```

## Профили и результаты

- Основные параметры находятся в `config/default.json`; более терпимый профиль — `config/pilot.json`.
- Профили этапа 7 — `config/file-transfer-4k.json` и `config/file-transfer-16k.json`.
- Ключи, сертификаты и локальные журналы создаются в `.state`; их не следует помещать в Git.
- Сырые и обработанные результаты записываются в `results`; эти данные также не включаются в Git по умолчанию.
- Если порт занят, укажите другой свободный порт в команде и bootstrap-адресах.

## Документы

- [Архитектура](docs/ARCHITECTURE.md)
- [Протокол](docs/PROTOCOL.md)
- [Модель угроз](docs/THREAT_MODEL.md)
- [План и инструкция этапа 8](docs/STAGE8_MANUAL.md)
- [Черновик интерпретации эксперимента](docs/STAGE8_RESULTS_DRAFT.md)
- [Матрица прослеживаемости](docs/REQUIREMENTS_TRACEABILITY.md)
- [Пояснительная записка](docs/COURSEWORK_REPORT.md)
