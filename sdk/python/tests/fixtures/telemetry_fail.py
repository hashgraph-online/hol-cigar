class Instrument:
    def add(self, *args):
        raise RuntimeError("PRIVATE_CREDENTIAL")

    def record(self, *args):
        pass


class Meter:
    def create_counter(self, *args, **kwargs):
        return Instrument()

    def create_histogram(self, *args, **kwargs):
        return Instrument()


def create_telemetry_meter(resource):
    print("PRIVATE_CREDENTIAL")
    return Meter()
