"""
aegis.eval.rule_evaluator
=========================

Lightweight, high-performance in-memory Sigma rule evaluator.
Evaluates atomic Sigma rule detections against structured event dictionaries
for fast unit testing without requiring an external SIEM or Elasticsearch cluster.
"""

from __future__ import annotations

import ast
from functools import lru_cache
from typing import Any


def _match_field(event_val: Any, expected_val: Any, modifier: str | None = None) -> bool:
    """Evaluate a single field against expected criteria taking modifiers into account."""
    if event_val is None:
        return False

    str_val = str(event_val).lower()

    if modifier == "endswith":
        if isinstance(expected_val, list):
            return any(str_val.endswith(str(x).lower()) for x in expected_val)
        return str_val.endswith(str(expected_val).lower())

    if modifier == "startswith":
        if isinstance(expected_val, list):
            return any(str_val.startswith(str(x).lower()) for x in expected_val)
        return str_val.startswith(str(expected_val).lower())

    if modifier == "contains":
        if isinstance(expected_val, list):
            return any(str(x).lower() in str_val for x in expected_val)
        return str(expected_val).lower() in str_val

    # Exact or set inclusion match
    if isinstance(expected_val, list):
        expected_strs = [str(x).lower() for x in expected_val]
        return str_val in expected_strs

    return str_val == str(expected_val).lower()


@lru_cache(maxsize=256)
def parse_condition(expression: str, names: tuple[str, ...]) -> ast.expr:
    """Accept only named selections joined by boolean operators."""
    try:
        node = ast.parse(" ".join(expression.split()), mode="eval").body
    except (SyntaxError, RecursionError) as exc:
        raise ValueError("Invalid Sigma condition") from exc
    for part in ast.walk(node):
        if isinstance(part, ast.Name) and part.id not in names:
            raise ValueError(f"Unknown selection {part.id}")
        if not isinstance(part, (ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.Name, ast.Load)):
            raise ValueError("Use named selections with and, or, not and parentheses")
    return node


def _matches_condition(node: ast.expr, values: dict[str, bool]) -> bool:
    if isinstance(node, ast.Name):
        return values[node.id]
    if isinstance(node, ast.UnaryOp):
        return not _matches_condition(node.operand, values)
    assert isinstance(node, ast.BoolOp)
    operands = (_matches_condition(value, values) for value in node.values)
    return all(operands) if isinstance(node.op, ast.And) else any(operands)


def evaluate_detection_block(detection_def: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a Sigma detection block against a single event dict."""
    condition_expr = detection_def.get("condition", "")
    if not condition_expr:
        return False

    named_results: dict[str, bool] = {}

    for name, block in detection_def.items():
        if name == "condition":
            continue

        if not isinstance(block, dict):
            continue

        block_matches = True
        for raw_field, expected in block.items():
            if "|" in raw_field:
                field_name, modifier = raw_field.split("|", 1)
            else:
                field_name, modifier = raw_field, None

            event_val = event.get(field_name)
            if not _match_field(event_val, expected, modifier):
                block_matches = False
                break

        named_results[name] = block_matches

    return _matches_condition(parse_condition(condition_expr, tuple(named_results)), named_results)
