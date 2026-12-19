# overlay-p2p

Реализация защищённой оверлейной P2P-сети на Python. Реализованы транспорт и DHT, TLS 1.3 с взаимной аутентификацией, а также многохоповый туннель сообщений.

## Быстрый запуск

Требуются Windows 11 и Python 3.13 x64. Из корня проекта выполните:

```powershell
py -3.13 -m venv .venv
.\run.bat -m pip install -r requirements-lock.txt
.\run.bat -m ruff check .
.\run.bat -m ruff format --check .
.\run.bat scripts\check_docs.py
.\run.bat -m pytest -q
```

Пошаговое руководство находится в [`USERGUIDE.md`](USERGUIDE.md), приемочная процедура — в [`docs/STAGE9_MANUAL.md`](docs/STAGE9_MANUAL.md).

## Этап 5

Проверить проект и запустить локальный стенд туннеля можно из PowerShell:

```powershell
.\run.bat -m pytest -q
.\run.bat tunnel_experiment.py --state-dir .state\stage5-manual --base-port 9500 --message "STAGE5_SECRET_CHECK_20261129"
```

Стенд запускает четыре логически независимые цепочки по три ретранслятора, проверяет подтверждения, сквозное шифрование, дедупликацию сообщения и переключение после отказа. Подробная ручная проверка и инструкция для Wireshark находятся в [`docs/STAGE5_MANUAL.md`](docs/STAGE5_MANUAL.md).

## Этап 6

Масштабный прогон выполняет две схемы по 15 узлов, 30 многошаговых `FIND_NODE` в каждой, проверку плотности таблиц и отказные сценарии:

```powershell
.\run.bat -m pytest -q
.\run.bat scale_experiment.py --state-dir .state\stage6 --output-dir results\stage6 --seed 6012026
```

Команды проверки и состав CSV/JSON-журналов описаны в [`docs/STAGE6_MANUAL.md`](docs/STAGE6_MANUAL.md). Для четырёх схем и 21 узла используйте расширенный режим из [инструкции](docs/STAGE6_MANUAL.md).

## Этап 7

Передача файлов выполняется блоками внутри уже построенного сквозного туннеля. Воспроизводимый запуск сравнивает два размера блока и сохраняет CSV, JSON и сетевые журналы:

```powershell
.\run.bat -m pytest -q
.\run.bat file_transfer_experiment.py --config config/file-transfer-4k.json --compare-config config/file-transfer-16k.json --state-dir .state\stage7 --output-dir results\stage7 --seed 7012026
```

План опыта, метрики и проверки описаны в [`docs/STAGE7_MANUAL.md`](docs/STAGE7_MANUAL.md).

## Этап 8

Повторяемые серии запускают пять независимых прогонов двух топологий, lookup и отказы хранителей/relay; результаты снабжаются manifest. Затем отдельный анализатор строит статистические таблицы и SVG-график непосредственно из сырых CSV:

```powershell
.\run.bat stage8_experiment.py --output-dir results\stage8 --state-dir .state\stage8 --seed 8012026 --repeats 5
.\run.bat analyze_stage8.py --input-dir results\stage8\raw --output-dir results\stage8\analysis
```

План, критерии готовности, полные команды и ограничения выводов приведены в [`docs/STAGE8_MANUAL.md`](docs/STAGE8_MANUAL.md).

## Документация и воспроизведение

- [Архитектура](docs/ARCHITECTURE.md), [протокол](docs/PROTOCOL.md) и [модель угроз](docs/THREAT_MODEL.md).
- [Пояснительная записка](docs/COURSEWORK_REPORT.md) и [матрица прослеживаемости требований](docs/REQUIREMENTS_TRACEABILITY.md).
- [Этап 9: чистая установка и приемка](docs/STAGE9_MANUAL.md).
- CI workflow: `.github/workflows/ci.yml`; закреплённые зависимости: `requirements-lock.txt`.

Дополнительные эксперименты и проверка результатов: [порядок запуска](docs/REPRODUCE.md).
