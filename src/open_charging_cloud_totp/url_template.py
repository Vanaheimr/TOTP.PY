# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""OCPP 2.1 / Open Charging Cloud URL template expansion for dynamic QR codes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from .generator import TotpOptions, generate_totps


@dataclass(frozen=True)
class TotpUrlResult:
    """Result of generating a dynamic TOTP URL."""

    current: str
    remaining_time: int
    end_time: int


def _replace_case_insensitive(text: str, placeholder: str, value: str) -> str:
    return re.sub(re.escape(placeholder), lambda _: value, text, flags=re.IGNORECASE)


def process_url_template(
    url_template: str,
    totp: str,
    *,
    version: str | None = None,
    charging_station_id: str | None = None,
    evse_id: str | None = None,
    connector_id: str | None = None,
    ev_roaming_evse_id: str | None = None,
    max_power: str | int | float | None = None,
    max_energy: str | int | float | None = None,
    max_time: str | int | float | None = None,
    max_soc: str | int | float | None = None,
    max_cost: str | None = None,
    tariff_id: str | None = None,
    charging_profile: str | None = None,
    end_time: str | None = None,
    ui_language: str | None = None,
    currency: str | None = None,
    signature: str | None = None,
) -> str:
    """Expand ``{TOTP}`` and optional OCPP / Open Charging Cloud placeholders."""
    pairs: list[tuple[str, str]] = [
        ("{TOTP}", totp),
        ("{version}", version or ""),
        ("{chargingstationid}", charging_station_id or ""),
        ("{evseId}", evse_id or ""),
        ("{evse}", evse_id or ""),
        ("{connectorId}", connector_id or ""),
        ("{evRoamingEVSEId}", ev_roaming_evse_id or ""),
        ("{roamingevseid}", ev_roaming_evse_id or ""),
        ("{maxPower}", "" if max_power is None else str(max_power)),
        ("{maxEnergy}", "" if max_energy is None else str(max_energy)),
        ("{maxTime}", "" if max_time is None else str(max_time)),
        ("{maxSoC}", "" if max_soc is None else str(max_soc)),
        ("{maxCost}", max_cost or ""),
        ("{tariffId}", tariff_id or ""),
        ("{chargingProfile}", charging_profile or ""),
        ("{endTime}", end_time or ""),
        ("{uiLanguage}", ui_language or ""),
        ("{currency}", currency or ""),
        ("{signature}", signature or ""),
    ]

    result = url_template
    for placeholder, value in pairs:
        result = _replace_case_insensitive(result, placeholder, value)
    return result


def generate_url(
    url_template: str,
    options: TotpOptions,
    *,
    timestamp: int | float | datetime | None = None,
    version: str | None = None,
    charging_station_id: str | None = None,
    evse_id: str | None = None,
    connector_id: str | None = None,
    ev_roaming_evse_id: str | None = None,
    max_power: str | int | float | None = None,
    max_energy: str | int | float | None = None,
    max_time: str | int | float | None = None,
    max_soc: str | int | float | None = None,
    max_cost: str | None = None,
    tariff_id: str | None = None,
    charging_profile: str | None = None,
    end_time: str | None = None,
    ui_language: str | None = None,
    currency: str | None = None,
    signature: str | None = None,
) -> TotpUrlResult:
    """Generate the current TOTP and substitute it into ``url_template``."""
    totps = generate_totps(options, timestamp=timestamp)
    url = process_url_template(
        url_template,
        totps.current,
        version=version,
        charging_station_id=charging_station_id,
        evse_id=evse_id,
        connector_id=connector_id,
        ev_roaming_evse_id=ev_roaming_evse_id,
        max_power=max_power,
        max_energy=max_energy,
        max_time=max_time,
        max_soc=max_soc,
        max_cost=max_cost,
        tariff_id=tariff_id,
        charging_profile=charging_profile,
        end_time=end_time,
        ui_language=ui_language,
        currency=currency,
        signature=signature,
    )
    return TotpUrlResult(
        current=url,
        remaining_time=totps.remaining_time,
        end_time=totps.end_time,
    )
