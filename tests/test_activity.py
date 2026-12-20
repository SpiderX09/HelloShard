from concurrent.futures import ThreadPoolExecutor

from helloshard.activity import ActivityBuffer, LOG_MAX_ENTRIES


def test_concurrent_repeats_are_counted_without_growing_the_buffer():
    activity = ActivityBuffer()
    event = ("WARNING", "Repeated failure")

    def write():
        for _ in range(5000):
            activity.put(event)

    with ThreadPoolExecutor(4) as pool:
        writers = [pool.submit(write) for _ in range(4)]
        for writer in writers:
            writer.result()
    assert activity.qsize() == 1
    assert activity.drain(1) == (0, [(event, 20000)])
    assert activity.empty()


def test_overflow_counts_events_and_preserves_recent_order():
    activity = ActivityBuffer()
    for _ in range(7):
        activity.put(("INFO", "oldest"))
    for i in range(LOG_MAX_ENTRIES + 1):
        activity.put(("INFO", str(i)))
    assert activity.qsize() == LOG_MAX_ENTRIES
    assert activity.drain(2) == (8, [(("INFO", "1"), 1), (("INFO", "2"), 1)])
    omitted, rest = activity.drain(LOG_MAX_ENTRIES)
    assert omitted == 0
    assert rest == [(("INFO", str(i)), 1) for i in range(3, LOG_MAX_ENTRIES + 1)]
    assert activity.empty()
