import struct
import unittest

from ctfkit import exif


def entry(tag, typ, count, value):
    return struct.pack("<HHI", tag, typ, count) + value


def build_jpeg(make=b"TestCam\x00", gps=True):
    # Layout: header(8) + IFD0 + data area, all offsets relative to the TIFF start.
    n_entries = 3 if gps else 2
    ifd0_size = 2 + n_entries * 12 + 4
    make_off = 8 + ifd0_size
    gps_ifd_off = make_off + len(make)
    ifd0 = struct.pack("<H", n_entries)
    ifd0 += entry(0x010F, 2, len(make), struct.pack("<I", make_off))
    ifd0 += entry(0x0112, 3, 1, struct.pack("<HH", 6, 0))
    if gps:
        ifd0 += entry(0x8825, 4, 1, struct.pack("<I", gps_ifd_off))
    ifd0 += b"\x00\x00\x00\x00"
    tiff = b"II*\x00" + struct.pack("<I", 8) + ifd0 + make
    if gps:
        lat_off = gps_ifd_off + 2 + 4 * 12 + 4
        lon_off = lat_off + 24
        rational = lambda a, b: struct.pack("<II", a, b)
        lat = rational(12, 1) + rational(58, 1) + rational(30, 1)
        lon = rational(77, 1) + rational(35, 1) + rational(0, 1)
        g = struct.pack("<H", 4)
        g += entry(1, 2, 2, b"N\x00\x00\x00")
        g += entry(2, 5, 3, struct.pack("<I", lat_off))
        g += entry(3, 2, 2, b"E\x00\x00\x00")
        g += entry(4, 5, 3, struct.pack("<I", lon_off))
        g += b"\x00\x00\x00\x00"
        tiff += g + lat + lon
    seg = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(seg) + 2) + seg + b"\xff\xd9"


class ExifTests(unittest.TestCase):
    def test_reads_ascii_and_short_tags(self):
        info = exif.parse(build_jpeg())
        self.assertEqual(info["Make"], "TestCam")
        self.assertEqual(info["Orientation"], 6)

    def test_gps_conversion(self):
        lat, lon = exif.parse(build_jpeg())["GPS"]
        self.assertAlmostEqual(lat, 12 + 58 / 60 + 30 / 3600)
        self.assertAlmostEqual(lon, 77 + 35 / 60)

    def test_no_gps(self):
        self.assertNotIn("GPS", exif.parse(build_jpeg(gps=False)))

    def test_jpeg_without_exif(self):
        self.assertEqual(exif.parse(b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xd9"), {})

    def test_not_jpeg(self):
        with self.assertRaises(ValueError):
            exif.parse(b"\x89PNG")

    def test_southern_western_hemisphere_is_negative(self):
        self.assertEqual(exif._to_degrees((10.0, 30.0, 0.0), "S"), -10.5)


if __name__ == "__main__":
    unittest.main()
