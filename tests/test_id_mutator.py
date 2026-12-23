import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from authscope.id_mutator import generate_candidate_ids, is_numeric, is_uuid, mutate_numeric


def test_is_numeric():
    assert is_numeric("101")
    assert not is_numeric("abc-101")


def test_is_uuid():
    assert is_uuid("550e8400-e29b-41d4-a716-446655440000")
    assert not is_uuid("101")


def test_mutate_numeric_spread():
    candidates = mutate_numeric("100", spread=2)
    assert candidates == ["98", "99", "101", "102"]


def test_mutate_numeric_never_negative():
    candidates = mutate_numeric("1", spread=3)
    assert all(int(c) >= 0 for c in candidates)


def test_generate_candidate_ids_includes_base_and_neighbours():
    out = generate_candidate_ids(["101"], global_id_pool=["999"], spread=1)
    assert "101" in out
    assert "100" in out and "102" in out
    assert "999" in out


def test_generate_candidate_ids_dedupes():
    out = generate_candidate_ids(["101", "102"], global_id_pool=["101"], spread=0)
    assert out.count("101") == 1
