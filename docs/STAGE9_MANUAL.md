# Этап 9. Документация и приёмка

## Чистая установка и приёмочный прогон (E9-1)

Распакуйте итоговый ZIP в отдельную чистую папку, откройте содержащуюся в нём папку `overlay_p2p_coursework_scaffold` в PyCharm. Откройте PowerShell Terminal в корне проекта и выполните:

```powershell
py -3.13 -m venv .venv
.\run.bat -m pip install --upgrade pip
.\run.bat -m pip install -r requirements-dev.txt
.\run.bat -m compileall -q src tests peer_demo.py lookup_experiment.py tunnel_experiment.py scale_experiment.py file_transfer_experiment.py stage8_experiment.py analyze_stage8.py scripts\check_docs.py
.\run.bat -m ruff check .
.\run.bat -m ruff format --check .
.\run.bat scripts\check_docs.py
.\run.bat -m pytest -q
.\run.bat stage8_experiment.py --output-dir results\stage8 --state-dir .state\stage8 --seed 8012026 --repeats 5
.\run.bat analyze_stage8.py --input-dir results\stage8\raw --output-dir results\stage8\analysis
```

Успешный прогон тестов завершается кодом 0. Эксперимент должен записать manifest и не менее пяти повторов, а анализатор — таблицу, SVG-график и текст интерпретации. Эксперимент сам поднимает узлы и закрывает listeners, отдельные окна для них не нужны.

## Комплект документов (E9-2)

Начальная точка — корневой `README.md`; пошаговая установка и команды собраны в `USERGUIDE.md`. Архитектура, протокол, модель угроз, планы этапов и пояснительная записка находятся в `docs/`. `scripts/check_docs.py` проверяет локальные ссылки и закрепление версий в lock-файле.

## Тесты и прослеживаемость (E9-3, E9-4)

Одна команда `.\run.bat -m pytest -q` запускает unit-, integration- и negative-тесты. Соответствие требований, модулей, тестов и результатов указано в `docs/REQUIREMENTS_TRACEABILITY.md`.

## Пояснительная записка (E9-5)

Текст записки находится в `docs/COURSEWORK_REPORT.md`. Он описывает цель, архитектуру, протокол, DHT, модель угроз, экспериментальный стенд, методику, результаты, угрозы валидности и ограничения. Фактические числа и интерпретация конкретного запуска обновляются командой `analyze_stage8.py`.

## Автоматическая проверка (E9-7, желательно)

`.github/workflows/ci.yml` запускает на Windows Python 3.13, устанавливает закреплённые зависимости, проверяет компиляцию, Ruff lint/format, локальные ссылки документации и полный pytest-набор. Workflow имеет только `contents: read` и не читает секреты. После отправки изменений в GitHub выполнение появится во вкладке **Actions**.

## Воспроизводимый архив (E9-8, опционально)

`requirements-lock.txt` фиксирует прямые и транзитивные версии Python-зависимостей. Итоговый ZIP и SHA-256 sidecar позволяют проверить целостность переданного архива. Контейнерные образы стенд не использует; публикация Git tag/release в удалённом репозитории в этот локальный контрольный прогон не входит.

Проверка скачанного архива в PowerShell:

```powershell
Get-FileHash .\overlay_p2p_coursework_scaffold.zip -Algorithm SHA256
Get-Content .\overlay_p2p_coursework_scaffold.zip.sha256
```

Требование презентации и доклада E9-6 выполняется отдельно и в этот этап работ не включено.
