"""Exercise totals use the units supplied by python-myfitnesspal."""

import asyncio
import json
from unittest.mock import Mock, patch

import pytest
from myfitnesspal.entry import Entry
from myfitnesspal.exercise import Exercise

from mfp_mcp import server


@pytest.mark.parametrize(
    "cardio,strength,kcal,kj",
    [
        (
            [{"kilojoules burned": 4158}, {"kilojoules burned": 100}],
            [{"kilojoules burned": 100}],
            1041.587,
            4358,
        ),
        ([{"calories burned": 120}, {"calories burned": -25}], [], 95, 397.48),
        ([{"calories burned": 0}], [{"sets": 3}], None, None),
        ([], [], 0, 0),
    ],
    ids=["sum-kJ-before-rounding", "signed-kcal", "unreported-strength-energy", "empty-day"],
)
def test_exercise_totals(cardio, strength, kcal, kj):
    client = Mock()
    client.get_date.return_value.exercises = [
        Exercise("cardiovascular", [Entry("Ride", values) for values in cardio]),
        Exercise("strength training", [Entry("Lift", values) for values in strength]),
    ]
    params = server.GetExercisesInput(date="2025-02-03", response_format="json")
    with patch.object(server, "get_mfp_client", return_value=client):
        result = json.loads(asyncio.run(server.mfp_get_exercises(params)))

    assert result["total_calories_burned"] == kcal
    assert result["total_kilojoules_burned"] == kj
    assert [entry["nutrition_information"] for entry in result["exercises"][0]["entries"]] == cardio
