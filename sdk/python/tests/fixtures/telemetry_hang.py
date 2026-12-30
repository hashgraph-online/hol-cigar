"""Synthetic blocking Meter; the parent must kill the isolated process."""

import time


class Instrument:
    def add(self, *args):
        time.sleep(60)

    def record(self, *args):
        pass


class Meter:
    def create_counter(self, *args, **kwargs):
        return Instrument()

    def create_histogram(self, *args, **kwargs):
        return Instrument()


def create_telemetry_meter(resource):
    return Meter()
