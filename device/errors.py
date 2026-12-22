class DeviceError(Exception):
    """A request was refused. The message is safe to show to the caller."""


class DeviceUnavailable(Exception):
    """The device will not accept connections in its current mode."""


class IntegrityError(Exception):
    """Stored or received data failed its integrity check."""
