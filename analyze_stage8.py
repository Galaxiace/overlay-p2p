"""Build derived statistics and SVG charts from stage-8 raw CSV only."""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
from pathlib import Path
from statistics import mean, median
from xml.sax.saxutils import escape

from stage8_experiment import REQUIRED_REPEATS, _code_fingerprint


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _numeric(rows: list[dict[str, str]], key: str) -> list[float]:
    return [float(row[key]) for row in rows if row.get(key) not in (None, "")]


def _p95(values: list[float]) -> float | None:
    if len(values) < 20:
        return None
    ordered = sorted(values)
    # Nearest-rank p95, only reported for n >= 20.
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def _stat_row(series: str, metric: str, values: list[float], unit: str) -> dict:
    if not values:
        raise ValueError(f"Для {series}/{metric} нет измерений")
    return {
        "series": series,
        "metric": metric,
        "n": len(values),
        "minimum": min(values),
        "maximum": max(values),
        "median": median(values),
        "mean": mean(values),
        "unit": unit,
        "p95": _p95(values),
        "p99": None,
        "outlier_rule": "none; all valid observations retained",
    }


def _bootstrap_cluster_mean_ci(
    values_by_run: dict[str, list[float]], seed: int
) -> tuple[float, float, float, int]:
    run_means = [mean(values) for _, values in sorted(values_by_run.items()) if values]
    if len(run_means) < 2:
        raise ValueError("Для кластерного интервала нужны минимум два независимых запуска")
    rng = random.Random(seed)
    estimates = sorted(mean(rng.choices(run_means, k=len(run_means))) for _ in range(5000))
    low = estimates[math.floor(0.025 * (len(estimates) - 1))]
    high = estimates[math.ceil(0.975 * (len(estimates) - 1))]
    return mean(run_means), low, high, len(run_means)


def _paired_run_difference_ci(
    star: dict[str, list[float]], ring: dict[str, list[float]], seed: int
) -> tuple[float, float, float, int]:
    shared_runs = sorted(set(star) & set(ring))
    differences = [mean(ring[run_id]) - mean(star[run_id]) for run_id in shared_runs]
    if len(differences) < 2:
        raise ValueError("Для парного сравнения нужны минимум два совпадающих повтора")
    rng = random.Random(seed)
    estimates = sorted(mean(rng.choices(differences, k=len(differences))) for _ in range(5000))
    low = estimates[math.floor(0.025 * (len(estimates) - 1))]
    high = estimates[math.ceil(0.975 * (len(estimates) - 1))]
    return mean(differences), low, high, len(differences)


def _write_stats(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _validate_source(raw: Path, project_root: Path) -> tuple[dict, dict]:
    manifest_path = raw.parent / "manifest.json"
    series_path = raw / "series.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("experiment") != "stage8_repeated_overlay_and_tunnel_measurements":
        raise ValueError("Manifest не описывает эксперимент этапа 8")
    if manifest.get("status") != "completed":
        raise ValueError("Серия этапа 8 не завершена; повторите stage8_experiment.py")
    if manifest.get("code_tree_sha256") != _code_fingerprint(project_root):
        raise ValueError("Код изменился после измерения; повторите эксперимент перед анализом")
    repeats = manifest.get("repeats")
    if not isinstance(repeats, int) or repeats < REQUIRED_REPEATS:
        raise ValueError(f"Для анализа требуется не менее {REQUIRED_REPEATS} повторов")
    series = json.loads(series_path.read_text(encoding="utf-8"))
    counts = series.get("counts", {})
    expected = {
        "convergence_observations": 2 * repeats,
        "lookups": 60 * repeats,
        "holder_failures": 2 * repeats,
        "relay_failures": repeats,
        "unique_message_deliveries": 6 * repeats,
    }
    if counts != expected or manifest.get("series_counts") != expected:
        raise ValueError(f"Объём данных не соответствует {repeats} завершённым повтором: {counts}")
    if not all(
        series.get(name) is True
        for name in (
            "all_networks_ready",
            "all_holder_failovers_found_record",
            "all_relay_failovers_recovered",
            "all_messages_acknowledged",
        )
    ):
        raise ValueError("В series.json есть непройденные критерии эксперимента")
    return manifest, series


def _plot_topology_comparison(groups: dict[str, dict[str, list[float]]], output: Path) -> dict:
    names = list(groups)
    intervals = {
        name: _bootstrap_cluster_mean_ci(groups[name], seed=8012026 + index)
        for index, name in enumerate(names)
    }
    paired_difference = _paired_run_difference_ci(groups["star"], groups["ring"], seed=8012126)
    left, right, width, height = 180, 740, 820, 360
    all_lows = [item[1] for item in intervals.values()]
    all_highs = [item[2] for item in intervals.values()]
    x_min = min(all_lows) * 0.9
    x_max = max(all_highs) * 1.1
    if x_max <= x_min:
        x_max = x_min + 1
    scale = (right - left) / (x_max - x_min)
    y_positions = {name: 120 + index * 95 for index, name in enumerate(names)}
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<text x="410" y="36" text-anchor="middle" font-family="Arial" font-size="19">FIND_NODE: среднее и кластерный 95% bootstrap CI</text>',
        f'<line x1="{left}" y1="285" x2="{right}" y2="285" stroke="#333"/>',
    ]
    for tick in range(6):
        value = x_min + (x_max - x_min) * tick / 5
        x = left + (value - x_min) * scale
        svg.append(f'<line x1="{x:.1f}" y1="285" x2="{x:.1f}" y2="292" stroke="#333"/>')
        svg.append(
            f'<text x="{x:.1f}" y="315" text-anchor="middle" font-family="Arial" font-size="12">{value:.2f}</text>'
        )
    svg.append(
        '<text x="460" y="346" text-anchor="middle" font-family="Arial" font-size="13">Задержка поиска, мс (меньше — быстрее)</text>'
    )
    colors = {"star": "#276FBF", "ring": "#D1495B"}
    for name in names:
        avg, low, high, run_count = intervals[name]
        y = y_positions[name]
        x1, x2, xm = (left + (v - x_min) * scale for v in (low, high, avg))
        color = colors.get(name, "#4C956C")
        svg.append(
            f'<text x="{left - 16}" y="{y + 5}" text-anchor="end" font-family="Arial" font-size="14">{escape(name)}</text>'
        )
        svg.append(
            f'<line x1="{x1:.1f}" y1="{y}" x2="{x2:.1f}" y2="{y}" stroke="{color}" stroke-width="4"/>'
        )
        svg.append(
            f'<line x1="{x1:.1f}" y1="{y - 8}" x2="{x1:.1f}" y2="{y + 8}" stroke="{color}" stroke-width="2"/>'
        )
        svg.append(
            f'<line x1="{x2:.1f}" y1="{y - 8}" x2="{x2:.1f}" y2="{y + 8}" stroke="{color}" stroke-width="2"/>'
        )
        svg.append(f'<circle cx="{xm:.1f}" cy="{y}" r="7" fill="{color}"/>')
        svg.append(
            f'<text x="{x2 + 9:.1f}" y="{y + 5}" font-family="Arial" font-size="12">mean {avg:.2f}; runs={run_count}</text>'
        )
    svg.append(
        '<text x="410" y="70" text-anchor="middle" font-family="Arial" font-size="12">Единица bootstrap: независимый запуск, а не отдельный lookup</text>'
    )
    svg.append("</svg>")
    output.write_text("\n".join(svg) + "\n", encoding="utf-8")
    return {
        name: {
            "lookup_observations": sum(len(values) for values in groups[name].values()),
            "independent_runs": item[3],
            "mean_of_run_means_ms": item[0],
            "cluster_bootstrap_95_ci_mean_ms": [item[1], item[2]],
        }
        for name, item in intervals.items()
    } | {
        "paired_difference_ring_minus_star_ms": {
            "independent_run_pairs": paired_difference[3],
            "mean": paired_difference[0],
            "cluster_bootstrap_95_ci": [paired_difference[1], paired_difference[2]],
        }
    }


def analyze(input_dir: str | Path, output_dir: str | Path) -> dict:
    raw = Path(input_dir)
    output = Path(output_dir)
    manifest, _series = _validate_source(raw, Path(__file__).resolve().parent)
    convergence = _read_csv(raw / "convergence.csv")
    lookups = _read_csv(raw / "lookups.csv")
    holders = _read_csv(raw / "holder_failures.csv")
    relays = _read_csv(raw / "relay_failures.csv")
    messages = _read_csv(raw / "message_deliveries.csv")
    expected_counts = manifest["series_counts"]
    actual_counts = {
        "convergence_observations": len(convergence),
        "lookups": len(lookups),
        "holder_failures": len(holders),
        "relay_failures": len(relays),
        "unique_message_deliveries": len(messages),
    }
    if actual_counts != expected_counts:
        raise ValueError(f"CSV неполны или не соответствуют manifest: {actual_counts}")
    if (
        not all(row["network_ready"].lower() == "true" for row in convergence)
        or not all(row["target_found"].lower() == "true" for row in lookups)
        or not all(row["lookup_after_failure_succeeded"].lower() == "true" for row in holders)
        or not all(row["failover_recovered"].lower() == "true" for row in relays)
        or not all(row["acknowledged"].lower() == "true" for row in messages)
    ):
        raise ValueError("CSV содержит незавершённые или неуспешные контрольные сценарии")
    output.mkdir(parents=True, exist_ok=True)

    stats = [
        _stat_row(
            "network_convergence", "convergence_ms", _numeric(convergence, "convergence_ms"), "ms"
        ),
        _stat_row(
            "network_readiness",
            "tls_edge_readiness_ms",
            _numeric(convergence, "tls_edge_readiness_ms"),
            "ms",
        ),
        _stat_row("lookup_all", "duration_ms", _numeric(lookups, "duration_ms"), "ms"),
        _stat_row("lookup_all", "rpc_count", _numeric(lookups, "rpc_count"), "RPC/search"),
        _stat_row(
            "lookup_all",
            "iteration_count",
            _numeric(lookups, "iteration_count"),
            "iterations/search",
        ),
        _stat_row("holder_failure", "rpc_count", _numeric(holders, "rpc_count"), "RPC/search"),
        _stat_row("message_delivery", "delivery_ms", _numeric(messages, "delivery_ms"), "ms"),
        _stat_row(
            "message_before_failure",
            "delivery_ms",
            _numeric([row for row in messages if row["phase"] == "before_failure"], "delivery_ms"),
            "ms",
        ),
        _stat_row(
            "message_after_failover",
            "delivery_ms",
            _numeric([row for row in messages if row["phase"] == "after_failover"], "delivery_ms"),
            "ms",
        ),
    ]
    for topology in ("star", "ring"):
        selected = [row for row in lookups if row["topology"] == topology]
        stats.append(
            _stat_row(f"lookup_{topology}", "duration_ms", _numeric(selected, "duration_ms"), "ms")
        )
    _write_stats(output / "statistics.csv", stats)
    (output / "statistics.json").write_text(
        json.dumps(
            {
                "source_manifest": "../manifest.json",
                "raw_data_unchanged": True,
                "statistics": stats,
                "quantile_policy": "nearest-rank p95 only for n >= 20; p99 omitted; no observations removed",
                "comparison_policy": "cluster bootstrap resamples independent run means; topology difference uses paired run-level differences",
                "time_units": "duration_ms and tls_edge_readiness_ms are milliseconds from monotonic performance counter",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    groups = {
        topology: {
            run_id: _numeric(
                [row for row in lookups if row["topology"] == topology and row["run_id"] == run_id],
                "duration_ms",
            )
            for run_id in sorted({row["run_id"] for row in lookups if row["topology"] == topology})
        }
        for topology in ("star", "ring")
    }
    comparison = _plot_topology_comparison(groups, output / "lookup_topology_ci.svg")
    star_mean = comparison["star"]["mean_of_run_means_ms"]
    ring_mean = comparison["ring"]["mean_of_run_means_ms"]
    paired = comparison["paired_difference_ring_minus_star_ms"]
    phase_stats = {row["series"]: row for row in stats if row["series"].startswith("message_")}
    result = {
        "manifest_experiment": manifest["experiment"],
        "raw_counts": {
            "convergence": len(convergence),
            "lookups": len(lookups),
            "holder_failures": len(holders),
            "relay_failures": len(relays),
            "message_deliveries": len(messages),
        },
        "success_counts": {
            "network_ready": sum(row["network_ready"].lower() == "true" for row in convergence),
            "known_target_found": sum(row["target_found"].lower() == "true" for row in lookups),
            "record_found_after_holder_failure": sum(
                row["lookup_after_failure_succeeded"].lower() == "true" for row in holders
            ),
            "relay_recovery": sum(row["failover_recovered"].lower() == "true" for row in relays),
            "messages_acknowledged": sum(row["acknowledged"].lower() == "true" for row in messages),
        },
        "topology_comparison": comparison,
        "message_delivery_by_phase": {
            name: {
                "n": row["n"],
                "median_ms": row["median"],
                "mean_ms": row["mean"],
                "maximum_ms": row["maximum"],
            }
            for name, row in phase_stats.items()
        },
        "interpretation": [
            f"В этом прогоне среднее по пяти независимым запускам: star {star_mean:.2f} мс, ring {ring_mean:.2f} мс; парная разность ring − star {paired['mean']:.2f} мс (95% кластерный bootstrap CI {paired['cluster_bootstrap_95_ci'][0]:.2f}…{paired['cluster_bootstrap_95_ci'][1]:.2f} мс).",
            "Обе схемы завершили все контрольные известные цели; отказ хранителя и отказ relay восстановлены во всех записанных случаях.",
            "Задержку доставки до отказа и после переключения следует интерпретировать раздельно: failover специально включает обнаружение отказа и восстановление маршрута.",
            "Сравнение star/ring относится к локальному стенду из 15 узлов и не доказывает поведение Internet-scale сети.",
            "Средние задержки включают планирование процессов и TLS накладные расходы локальной машины.",
            "Успешные контрольные серии подтверждают только заданные сценарии; они не доказывают анонимность или устойчивость к Eclipse/Sybil.",
            "Разброс измерений показан 95% bootstrap-интервалом для среднего; выбросы сохранены.",
        ],
    }
    (output / "analysis_summary.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    _write_interpretation(output / "results_interpretation.md", result)
    print(f"Анализ завершён по исходным данным: {raw}")
    print(f"Таблица: {output / 'statistics.csv'}")
    print(f"График сравнения: {output / 'lookup_topology_ci.svg'}")
    return result


def _write_interpretation(path: Path, result: dict) -> None:
    comparison = result["topology_comparison"]
    difference = comparison["paired_difference_ring_minus_star_ms"]
    phases = result["message_delivery_by_phase"]
    before = phases["message_before_failure"]
    after = phases["message_after_failover"]
    text = f"""# Черновик интерпретации результатов этапа 8

## Основные результаты

В эксперименте использованы две топологии по 15 узлов, пять независимых повторов для каждой схемы и 30 поисков в каждом повторе. Всего выполнено {result["raw_counts"]["lookups"]} поисков; найдено {result["success_counts"]["known_target_found"]} из {result["raw_counts"]["lookups"]} контрольных целей. Все цели отсутствовали в начальной таблице инициатора.

Среднее время поиска, усреднённое сначала внутри каждого запуска, затем по независимым запускам: star — {comparison["star"]["mean_of_run_means_ms"]:.2f} мс; ring — {comparison["ring"]["mean_of_run_means_ms"]:.2f} мс. Парная разность ring − star равна {difference["mean"]:.2f} мс; 95% кластерный bootstrap-интервал для неё составляет {difference["cluster_bootstrap_95_ci"][0]:.2f}…{difference["cluster_bootstrap_95_ci"][1]:.2f} мс. Отрицательное значение соответствует меньшей задержке ring в этих условиях. Единицей повторной выборки является запуск, а не отдельный lookup.

В сценариях DHT запись находилась после отказа хранителя в {result["success_counts"]["record_found_after_holder_failure"]} из {result["raw_counts"]["holder_failures"]} случаев. После отказа relay восстановление маршрута прошло в {result["success_counts"]["relay_recovery"]} из {result["raw_counts"]["relay_failures"]} запусков. Подтверждены {result["success_counts"]["messages_acknowledged"]} из {result["raw_counts"]["message_deliveries"]} уникальных доставок.

Задержка сообщений показана отдельно по фазам. До отказа: n={before["n"]}, медиана {before["median_ms"]:.2f} мс, среднее {before["mean_ms"]:.2f} мс. После переключения: n={after["n"]}, медиана {after["median_ms"]:.2f} мс, среднее {after["mean_ms"]:.2f} мс. Задержку после отказа нельзя смешивать с обычной доставкой: она включает обнаружение отказа и восстановление маршрута.

## Ограничения и валидность

Измерения проведены на одном компьютере через loopback; результаты включают планирование процессов, TLS и нагрузку данной машины. Вывод о преимуществе ring относится только к этому стенду, выбранным параметрам и пяти повторным запускам. Эти данные не доказывают Интернет-масштабируемость, анонимность или защиту от Eclipse/Sybil. Bootstrap-интервалы отражают разброс пяти запусков; при пяти кластерах оценка неопределённости остаётся грубой. Отдельные ошибки инфраструктуры, не связанные с проверяемым сценарием, не удалялись из сырых данных.

Числа в этом черновике формируются скриптом `analyze_stage8.py` непосредственно из CSV и JSON каталога `raw`; при повторном анализе текст обновляется вместе со сводками.
"""
    path.write_text(text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Статистика и графики этапа 8 из неизменённых CSV/JSON"
    )
    parser.add_argument("--input-dir", default="results/stage8/raw")
    parser.add_argument("--output-dir", default="results/stage8/analysis")
    args = parser.parse_args()
    try:
        analyze(args.input_dir, args.output_dir)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.exit(1, f"Ошибка анализа этапа 8: {exc}\n")


if __name__ == "__main__":
    main()
