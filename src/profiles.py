"""Programming families reported by the cluster's hardware-reference job."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    chip: str
    generation: int
    dump_size: int
    flash_regions: tuple
    program_regions: tuple

    def segments(self, data):
        if len(data) != self.dump_size:
            raise ValueError(f"{self.chip} requires a {self.dump_size}-byte BIN")
        result = []
        offset = 0
        for flash_start, flash_end in self.flash_regions:
            for start, end in self.program_regions:
                lower = max(start, flash_start)
                upper = min(end, flash_end)
                if lower < upper:
                    result.append((lower, data[offset + lower - flash_start : offset + upper - flash_start]))
            offset += flash_end - flash_start
        return result


PROFILES = {
    b"N21": Profile(
        "M90F394H",
        1,
        0x60000,
        ((0xF90000, 0xFC0000), (0xFD0000, 0x1000000)),
        ((0xF90000, 0xFC0000), (0xFD0000, 0xFFA000)),
    ),
    b"LV0": Profile(
        "M90F395H",
        2,
        0x80000,
        ((0xF80000, 0x1000000),),
        ((0xF80000, 0xFBA000), (0xFBC000, 0xFFC000)),
    ),
    b"CV0": Profile(
        "M90F395HA",
        3,
        0x80000,
        ((0xF80000, 0x1000000),),
        ((0xF80000, 0xFBA000), (0xFBC000, 0xFFC000)),
    ),
}


def profile_from_reference(data):
    data = bytes(data)
    if len(data) < 7:
        raise ValueError("The cluster returned an incomplete hardware reference")
    marker = data[4:7]
    try:
        return PROFILES[marker]
    except KeyError:
        raise ValueError(f"Unknown cluster hardware reference: {data[:7].decode('ascii', errors='replace')}") from None
