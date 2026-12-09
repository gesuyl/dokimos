from dokimos.guest.faults import (
    DokimosFault,
    EnvironmentFault,
    Fault,
    GuestError,
    TargetFault,
)


def test_each_subclass_carries_its_fault():
    assert EnvironmentFault("x").fault is Fault.ENVIRONMENT
    assert TargetFault("x").fault is Fault.TARGET
    assert DokimosFault("x").fault is Fault.DOKIMOS
    assert GuestError("x").fault is Fault.DOKIMOS  # the default owner is us


def test_diagnosis_rides_the_error():
    error = EnvironmentFault("vm down", diagnosis="restart the VM")
    assert str(error) == "vm down"
    assert error.diagnosis == "restart the VM"
