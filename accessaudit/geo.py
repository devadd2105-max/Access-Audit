"""Distances between places. When a sign-in has no coordinates, the middle of its country is used,
which is rough for big countries (see the README's limits)."""
import math

# rough centre points (lat, lon) for countries likely to show up; two-letter ISO codes
CENTRES = {
    "SG": (1.35, 103.82), "MY": (4.2, 101.98), "ID": (-2.5, 118.0), "TH": (15.87, 100.99), "VN": (14.06, 108.28),
    "PH": (12.88, 121.77), "CN": (35.86, 104.2), "HK": (22.32, 114.17), "TW": (23.7, 120.96), "JP": (36.2, 138.25),
    "KR": (35.91, 127.77), "KP": (40.34, 127.51), "IN": (20.59, 78.96), "PK": (30.38, 69.35), "BD": (23.68, 90.36),
    "AU": (-25.27, 133.78), "NZ": (-40.9, 174.89), "US": (37.09, -95.71), "CA": (56.13, -106.35), "MX": (23.63, -102.55),
    "BR": (-14.24, -51.93), "AR": (-38.42, -63.62), "GB": (55.38, -3.44), "IE": (53.41, -8.24), "FR": (46.23, 2.21),
    "DE": (51.17, 10.45), "NL": (52.13, 5.29), "BE": (50.5, 4.47), "ES": (40.46, -3.75), "PT": (39.4, -8.22),
    "IT": (41.87, 12.57), "CH": (46.82, 8.23), "SE": (60.13, 18.64), "NO": (60.47, 8.47), "FI": (61.92, 25.75),
    "PL": (51.92, 19.15), "UA": (48.38, 31.17), "RU": (61.52, 105.32), "TR": (38.96, 35.24), "IL": (31.05, 34.85),
    "AE": (23.42, 53.85), "SA": (23.89, 45.08), "IR": (32.43, 53.69), "EG": (26.82, 30.8), "NG": (9.08, 8.68),
    "ZA": (-30.56, 22.94), "KE": (-0.02, 37.91), "RO": (45.94, 24.97), "BG": (42.73, 25.49), "LT": (55.17, 23.88),
}


def km(a, b):
    """Great-circle distance in km between two (lat, lon) points."""
    (la1, lo1), (la2, lo2) = a, b
    p1, p2 = math.radians(la1), math.radians(la2)
    dp, dl = p2 - p1, math.radians(lo2 - lo1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(h)))


def where(e):
    """(lat, lon) for a sign-in, or None."""
    if e.lat is not None and e.lon is not None and -90 <= e.lat <= 90 and -180 <= e.lon <= 180:
        return (e.lat, e.lon)
    return CENTRES.get((e.country or "").upper())
