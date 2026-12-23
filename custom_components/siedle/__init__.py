"""The Siedle integration."""
import json
import asyncio
import logging
import os
import re
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.components.http import HomeAssistantView
import homeassistant.helpers.config_validation as cv
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers import issue_registry as ir

from .const import (
    DOMAIN,
    SIEDLE_DATA_DIR,
    TASK_NAME_FCM_SETUP,
    SERVICE_OPEN_DOOR,
    SERVICE_TOGGLE_LIGHT,
    SERVICE_HANGUP,
    SERVICE_CALL_DOOR,
    ATTR_CONTACT_ID,
    CONF_EXT_SIP_ENABLED,
    CONF_EXT_SIP_HOST,
    CONF_EXT_SIP_PORT,
    CONF_EXT_SIP_USERNAME,
    CONF_EXT_SIP_PASSWORD,
    CONF_EXT_SIP_TRANSPORT,
    CONF_FORWARD_ENABLED,
    CONF_FORWARD_TO_NUMBER,
    CONF_FORWARD_FROM_NUMBER,
    CONF_AUTO_ANSWER,
    CONF_RECORDING_ENABLED,
    CONF_RECORDING_DURATION,
    CONF_RECORDING_PATH,
    DEFAULT_EXT_SIP_PORT,
    DEFAULT_EXT_SIP_TRANSPORT,
    DEFAULT_RECORDING_DURATION,
    DEFAULT_RECORDING_PATH,
    CONF_FCM_ENABLED,
    CONF_FCM_DEVICE_NAME,
    DEFAULT_FCM_DEVICE_NAME,
    SIGNAL_SIEDLE_CONNECTION_UPDATE,
    # F1: Forward timeout
    CONF_FORWARD_TIMEOUT,
    CONF_GAIN_DOOR_TO_PHONE,
    CONF_GAIN_PHONE_TO_DOOR,
    DEFAULT_FORWARD_TIMEOUT,
    # F2: Multi-target (uses CONF_FORWARD_TO_NUMBER)
    # F6: Schedule
    CONF_FORWARD_SCHEDULE_ENABLED,
    CONF_FORWARD_SCHEDULE_START,
    CONF_FORWARD_SCHEDULE_END,
    CONF_FORWARD_SCHEDULE_DAYS,
    DEFAULT_FORWARD_SCHEDULE_START,
    DEFAULT_FORWARD_SCHEDULE_END,
    DEFAULT_FORWARD_SCHEDULE_DAYS,
    # F8: DTMF
    CONF_DTMF_ENABLED,
    CONF_DTMF_DOOR_CODE,
    CONF_DTMF_LIGHT_CODE,
    DEFAULT_DTMF_DOOR_CODE,
    DEFAULT_DTMF_LIGHT_CODE,
    # F12: Multi-button
    CONF_DOORBELL_BUTTONS,
    # F4: Call history
    CONF_CALL_HISTORY_SIZE,
    DEFAULT_CALL_HISTORY_SIZE,
    # F13: FritzBox
    CONF_FRITZBOX_ENABLED,
    CONF_FRITZBOX_HOST,
    CONF_FRITZBOX_USER,
    CONF_FRITZBOX_PASSWORD,
    CONF_FRITZBOX_PHONE_NUMBER,
    DEFAULT_FRITZBOX_HOST,
    DEFAULT_FRITZBOX_USER,
)
from .siedle_api import Siedle
from .fcm_handler import SiedleFCMHandler
from .ringing import RingMerger
from .recordings import (
    LEGACY_RECORDING_PATH,
    RECORDING_URL,
    collect_recordings,
    is_public_path,
    move_recordings,
    recording_file,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR, Platform.BINARY_SENSOR, Platform.BUTTON, Platform.CAMERA, Platform.SWITCH]

_reloading_entries: set = set()

# This integration is config entry only
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: dict):
    """Set up the Siedle component."""
    hass.data.setdefault(DOMAIN, {})
    
    # Register QR callback and scanner API endpoints only once
    try:
        hass.http.register_view(SiedleQRCallbackView())
        _LOGGER.info("Registered Siedle QR callback view at /api/siedle/qr_callback")
    except ValueError:
        _LOGGER.debug("Siedle QR callback view already registered")

    try:
        hass.http.register_view(SiedleRecordingView())
    except ValueError:
        _LOGGER.debug("Siedle recording view already registered")

    try:
        hass.http.register_view(SiedleQRScannerScriptView())
    except ValueError:
        _LOGGER.debug("Siedle QR scanner script view already registered")

    try:
        hass.http.register_view(SiedleQRScannerView())
        _LOGGER.info("Registered Siedle QR scanner view at /api/siedle/qr_scanner")
    except ValueError:
        _LOGGER.debug("Siedle QR scanner view already registered")
    
    return True


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """1.1 -> 1.2: move recordings out of www/, which is served without a login."""
    if entry.version == 1 and entry.minor_version < 2:
        options = dict(entry.options)
        if options.get(CONF_RECORDING_PATH, LEGACY_RECORDING_PATH) == LEGACY_RECORDING_PATH:
            old_dir = hass.config.path(LEGACY_RECORDING_PATH)
            try:
                moved = await hass.async_add_executor_job(
                    move_recordings, old_dir, hass.config.path(DEFAULT_RECORDING_PATH)
                )
            except OSError as err:
                # The path stays as it is; the repair issue tells the user
                _LOGGER.warning("Could not move recordings out of %s: %s", old_dir, err)
                options[CONF_RECORDING_PATH] = LEGACY_RECORDING_PATH
            else:
                options[CONF_RECORDING_PATH] = DEFAULT_RECORDING_PATH
                if moved:
                    _LOGGER.warning(
                        "Moved %d recordings from %s to %s: files below www/ can be "
                        "downloaded without a login. /local/ links to them no longer work",
                        moved, LEGACY_RECORDING_PATH, DEFAULT_RECORDING_PATH,
                    )
                if os.path.isdir(old_dir):
                    _LOGGER.warning("Some files are still in %s, please move them yourself", old_dir)
        hass.config_entries.async_update_entry(entry, options=options, minor_version=2)
    if entry.version == 1 and entry.minor_version < 3:
        # 1.2 -> 1.3: recordings were written next to the folder they are read from
        base_dir = hass.config.path(entry.options.get(CONF_RECORDING_PATH, DEFAULT_RECORDING_PATH))
        try:
            moved = await hass.async_add_executor_job(collect_recordings, base_dir)
        except OSError as err:
            _LOGGER.warning(
                "Could not move the recordings in %s into its doorbell folder, "
                "please move them yourself: %s", base_dir, err,
            )
        else:
            if moved:
                _LOGGER.info("Moved %d recordings into %s/doorbell", moved, base_dir)
        hass.config_entries.async_update_entry(entry, minor_version=3)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry):
    """Set up Siedle from a config entry."""
    recording_base = entry.options.get(CONF_RECORDING_PATH, DEFAULT_RECORDING_PATH)
    issue_id = f"public_recording_path_{entry.entry_id}"
    if is_public_path(recording_base):
        ir.async_create_issue(
            hass, DOMAIN, issue_id,
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key="public_recording_path",
            translation_placeholders={"path": recording_base},
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, issue_id)

    setup_info = entry.data.get("setup_info")
    token = entry.data.get("token")
    setup_data = entry.data.get("setup_data")
    shared_secret = entry.data.get("shared_secret")  # Decrypted secret (hex string)
    endpoint_id = entry.data.get("endpoint_id")
    transfer_secret = entry.data.get("transfer_secret")

    # Ensure Siedle data directory exists (for tokens, cache, etc.)
    siedle_data_dir = hass.config.path(SIEDLE_DATA_DIR)
    os.makedirs(siedle_data_dir, exist_ok=True)

    # Migrate old token files from config root to siedle/ subfolder
    old_token_path = hass.config.path(f".siedle_token_{entry.entry_id}.json")
    new_token_path = os.path.join(siedle_data_dir, f"token_{entry.entry_id}.json")
    if os.path.exists(old_token_path) and not os.path.exists(new_token_path):
        try:
            os.rename(old_token_path, new_token_path)
            _LOGGER.info("Migrated token file to siedle/ subfolder")
        except OSError as e:
            _LOGGER.warning("Could not migrate token file: %s", e)

    # Migrate old FCM credentials from config root to .storage/
    old_fcm_path = hass.config.path(f".siedle_fcm_{entry.entry_id}.json")
    new_fcm_path = hass.config.path(".storage", f"siedle_fcm_{entry.entry_id}.json")
    if os.path.exists(old_fcm_path) and not os.path.exists(new_fcm_path):
        try:
            os.rename(old_fcm_path, new_fcm_path)
            _LOGGER.info("Migrated FCM credentials to .storage/")
        except OSError as e:
            _LOGGER.warning("Could not migrate FCM credentials: %s", e)

    # Initialize Siedle API
    try:
        # Use cached token if available, otherwise authorize
        if token and setup_data:
            _LOGGER.info("Using cached token from config entry")
            siedle = await hass.async_add_executor_job(
                lambda: Siedle(
                    token=token,
                    token_cache_file=new_token_path,
                )
            )
            # Restore setupData, endpoint_id, transferSecret, and DECRYPTED sharedSecret
            siedle._setupData = setup_data
            siedle._endpoint_id = endpoint_id
            siedle._transferSecret = transfer_secret
            # Restore decrypted sharedSecret (critical for door/light control!)
            if shared_secret:
                siedle._sharedSecret = bytes.fromhex(shared_secret)
                _LOGGER.info("Restored decrypted sharedSecret from config entry")
            else:
                _LOGGER.warning("No sharedSecret in config - door/light control may not work!")
            # Load config and contacts
            await hass.async_add_executor_job(siedle._load_config)
            await hass.async_add_executor_job(siedle._load_contacts)
        else:
            _LOGGER.info("No cached token, authorizing with setup info")
            siedle = await hass.async_add_executor_job(
                lambda: Siedle(
                    setupInfo=setup_info,
                    token_cache_file=new_token_path,
                )
            )
    except Exception as err:
        _LOGGER.error("Failed to setup Siedle: %s", err)
        raise ConfigEntryNotReady from err

    # Setup data coordinator
    coordinator = SiedleDataUpdateCoordinator(hass, siedle, entry)
    await coordinator.async_config_entry_first_refresh()

    # Store coordinator
    hass.data[DOMAIN][entry.entry_id] = {
        "api": siedle,
        "coordinator": coordinator,
        "sip_manager": None,
        "rtp_bridge": None,
        "fcm_handler": None,
        "last_recording_sensor": None,
        "call_history_sensor": None,
        "fritzbox_dialer": None,
    }

    def _sip_registered() -> bool:
        manager = hass.data.get(DOMAIN, {}).get(entry.entry_id, {}).get("sip_manager")
        return bool(manager and manager._siedle_conn and manager._siedle_conn.registered)

    ring_merger = RingMerger(hass.loop, _sip_registered)
    entry.async_on_unload(ring_merger.close)
    hass.data[DOMAIN][entry.entry_id]["ring_merger"] = ring_merger

    # ============== Setup SIP Call Manager ==============
    sip_manager = None
    rtp_bridge = None
    
    if entry.options.get("enable_sip", True):
        try:
            from .sip_manager import SipCallManager, SipConfig, SipTransport
            from .rtp_handler import RtpBridge
            
            # Get Siedle SIP credentials
            sip_creds = await hass.async_add_executor_job(siedle.get_sip_credentials)
            
            if sip_creds:
                # Log SIP credentials for debugging (obfuscate password)
                _LOGGER.debug(
                    "SIP credentials loaded: host=%s, port=%s, user=%s, protocol=%s",
                    sip_creds.get("host"),
                    sip_creds.get("port"),
                    sip_creds.get("username"),
                    sip_creds.get("protocol", "unknown"),
                )
                siedle_sip_config = SipConfig.from_dict(sip_creds)
                
                # Check for external SIP configuration
                external_sip_config = None
                if entry.options.get(CONF_EXT_SIP_ENABLED, False):
                    ext_host = entry.options.get(CONF_EXT_SIP_HOST)
                    if ext_host:
                        transport_str = entry.options.get(CONF_EXT_SIP_TRANSPORT, DEFAULT_EXT_SIP_TRANSPORT)
                        external_sip_config = SipConfig(
                            host=ext_host,
                            port=entry.options.get(CONF_EXT_SIP_PORT, DEFAULT_EXT_SIP_PORT),
                            username=entry.options.get(CONF_EXT_SIP_USERNAME, ""),
                            password=entry.options.get(CONF_EXT_SIP_PASSWORD, ""),
                            transport=SipTransport(transport_str),
                            display_name="Siedle Türstation",
                        )
                        _LOGGER.debug("External SIP configured: %s", ext_host)
                
                # Get forwarding settings
                # The forwarding switch turns forwarding on and off at runtime.
                # forward_enabled is no longer an option; entries that still
                # carry it use it as the switch's start value.
                forward_enabled = entry.options.get(CONF_FORWARD_ENABLED, True)
                forward_to = entry.options.get(CONF_FORWARD_TO_NUMBER)
                forward_from = entry.options.get(CONF_FORWARD_FROM_NUMBER)
                
                # Auto-answer if explicitly enabled OR if recording is enabled (can't record without answering)
                recording_enabled = entry.options.get(CONF_RECORDING_ENABLED, False)
                auto_answer = entry.options.get(CONF_AUTO_ANSWER, False) or recording_enabled
                
                if recording_enabled and not entry.options.get(CONF_AUTO_ANSWER, False):
                    _LOGGER.info("Auto-answer enabled because recording is active")
                
                # Get recording settings
                recording_path = None
                recording_duration = None
                if recording_enabled:
                    base_path = entry.options.get(CONF_RECORDING_PATH, DEFAULT_RECORDING_PATH)
                    recording_duration = entry.options.get(CONF_RECORDING_DURATION, DEFAULT_RECORDING_DURATION)
                    recording_path = hass.config.path(base_path, "doorbell")
                    os.makedirs(recording_path, exist_ok=True)
                    _LOGGER.debug("Recording configured: path=%s, duration=%ss", recording_path, recording_duration)
                
                # Create SIP Call Manager
                sip_manager = SipCallManager(
                    siedle_config=siedle_sip_config,
                    external_config=external_sip_config,
                    forward_to_number=forward_to,
                    forward_enabled=forward_enabled,
                    forward_from_number=forward_from,
                    auto_answer=auto_answer,
                    recording_enabled=recording_enabled,
                    recording_path=recording_path,
                    recording_duration=recording_duration,
                    # F1: Forward timeout
                    forward_timeout=entry.options.get(CONF_FORWARD_TIMEOUT, DEFAULT_FORWARD_TIMEOUT),
                    # F6: Schedule
                    forward_schedule_enabled=entry.options.get(CONF_FORWARD_SCHEDULE_ENABLED, False),
                    forward_schedule_start=entry.options.get(CONF_FORWARD_SCHEDULE_START, DEFAULT_FORWARD_SCHEDULE_START),
                    forward_schedule_end=entry.options.get(CONF_FORWARD_SCHEDULE_END, DEFAULT_FORWARD_SCHEDULE_END),
                    forward_schedule_days=entry.options.get(CONF_FORWARD_SCHEDULE_DAYS, DEFAULT_FORWARD_SCHEDULE_DAYS),
                    # F8: DTMF
                    dtmf_enabled=entry.options.get(CONF_DTMF_ENABLED, False),
                    dtmf_door_code=entry.options.get(CONF_DTMF_DOOR_CODE, DEFAULT_DTMF_DOOR_CODE),
                    dtmf_light_code=entry.options.get(CONF_DTMF_LIGHT_CODE, DEFAULT_DTMF_LIGHT_CODE),
                    # F12: Multi-button
                    doorbell_buttons=entry.options.get(CONF_DOORBELL_BUTTONS, {}),
                )
                
                # Give SIP manager access to Siedle API (for DTMF door opener)
                sip_manager.siedle_api = siedle
                
                # Create RTP Bridge
                rtp_bridge = RtpBridge()
                rtp_bridge.set_gains(
                    entry.options.get(CONF_GAIN_DOOR_TO_PHONE, 0),
                    entry.options.get(CONF_GAIN_PHONE_TO_DOOR, 0),
                )
                sip_manager.rtp_bridge = rtp_bridge
                
                # Set callbacks
                sip_manager.set_on_doorbell(
                    lambda data: _sip_doorbell_callback(hass, entry, data, ring_merger)
                )
                sip_manager.set_on_call_state_change(
                    lambda state, data: _sip_state_callback(hass, entry, state, data)
                )
                
                # Wire DTMF action callback (F8) — fires HA events when DTMF actions are executed
                if entry.options.get(CONF_DTMF_ENABLED, False):
                    def _dtmf_action_callback(action: str, code: str):
                        _LOGGER.info("DTMF action: %s", action)
                        hass.loop.call_soon_threadsafe(
                            hass.bus.async_fire,
                            f"{DOMAIN}_dtmf_action",
                            {
                                "action": action,
                                "code": code,
                                "entry_id": entry.entry_id,
                            },
                        )
                    sip_manager.set_on_dtmf_action(_dtmf_action_callback)
                
                # Start SIP manager in background
                _LOGGER.info("Starting new SIP Call Manager...")
                started = await hass.async_add_executor_job(sip_manager.start)
                
                hass.data[DOMAIN][entry.entry_id]["sip_manager"] = sip_manager
                hass.data[DOMAIN][entry.entry_id]["rtp_bridge"] = rtp_bridge
                if started:
                    _LOGGER.info("SIP Call Manager started successfully")
                    # Notify sensors immediately that SIP is now connected
                    async_dispatcher_send(hass, SIGNAL_SIEDLE_CONNECTION_UPDATE)
                else:
                    _LOGGER.warning("Siedle SIP server not reachable yet - retrying in the background")
            else:
                _LOGGER.warning("No SIP credentials available - using legacy SIP listener")
                # Fallback to old SIP listener
                await hass.async_add_executor_job(
                    siedle.start_sip_listener,
                    lambda event_type, data: _sip_callback(hass, entry, event_type, data)
                )
                
        except Exception as e:
            _LOGGER.error("Failed to start SIP Call Manager: %s", e)
            _LOGGER.exception(e)
            # Fallback to basic SIP listener
            try:
                await hass.async_add_executor_job(
                    siedle.start_sip_listener,
                    lambda event_type, data: _sip_callback(hass, entry, event_type, data)
                )
            except Exception:
                _LOGGER.debug("Fallback legacy SIP listener also failed to start")

    # Setup platforms
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Start MQTT if enabled (for device status)
    if entry.options.get("enable_mqtt", True):
        # MQTT only carries device status. A failure here must not abort the
        # setup: SIP is already running by now and would be started a second
        # time on the next attempt.
        try:
            await hass.async_add_executor_job(
                siedle.connect_mqtt, 
                lambda topic, payload: _mqtt_callback(hass, entry, topic, payload)
            )
        except Exception as e:
            _LOGGER.warning("MQTT connection failed, continuing without device status: %s", e)
        # Notify sensors that MQTT connection state may have changed
        async_dispatcher_send(hass, SIGNAL_SIEDLE_CONNECTION_UPDATE)

    # ============== Setup FCM Push Handler (Primary Doorbell Detection) ==============
    # FCM is the most reliable way to detect doorbell rings!
    # Start in background to not block config entry setup
    if entry.options.get(CONF_FCM_ENABLED, True):  # Enabled by default!
        async def _start_fcm_handler():
            """Start FCM handler in background."""
            try:
                # Get access token for Siedle API
                access_token = siedle._token.get("access_token") if siedle._token else None
                
                if access_token:
                    # Get shared secret for name encryption
                    shared_secret = siedle._sharedSecret if hasattr(siedle, '_sharedSecret') else None
                    
                    # Get device name from options, or use HA location name
                    device_name = entry.options.get(
                        CONF_FCM_DEVICE_NAME,
                        hass.config.location_name or DEFAULT_FCM_DEVICE_NAME
                    )
                    
                    fcm_handler = SiedleFCMHandler(
                        hass=hass,
                        entry_id=entry.entry_id,
                        access_token=access_token,
                        shared_secret=shared_secret,
                        device_name=device_name,
                        # Read the token at call time: it is rotated behind our
                        # back, and a stale copy makes re-registration fail with
                        # 401 invalid_token.
                        token_provider=lambda: (siedle._token or {}).get("access_token"),
                        on_ring=ring_merger.push,
                    )
                    
                    # Store before the first await: async_start() takes seconds,
                    # and an unload in that window must find the handler to
                    # shut it down, or its listener keeps running orphaned.
                    hass.data[DOMAIN][entry.entry_id]["fcm_handler"] = fcm_handler
                    started = await fcm_handler.async_start()
                    if started:
                        _LOGGER.info("FCM doorbell detection started successfully")
                        # Notify sensors immediately that FCM is now connected
                        async_dispatcher_send(hass, SIGNAL_SIEDLE_CONNECTION_UPDATE)
                    else:
                        _LOGGER.warning("Failed to start FCM handler - doorbell detection via FCM disabled")
                else:
                    _LOGGER.warning("No access token available for FCM registration")
            except Exception as e:
                _LOGGER.exception("Failed to setup FCM handler: %s", e)
        
        # Start FCM in background - don't block setup
        entry.async_create_background_task(hass, _start_fcm_handler(), TASK_NAME_FCM_SETUP)

    # ============== Setup Fritz!Box Dialer (F13) ==============
    if entry.options.get(CONF_FRITZBOX_ENABLED, False):
        try:
            from .fritzbox import FritzBoxDialer
            
            fritzbox_dialer = FritzBoxDialer(
                host=entry.options.get(CONF_FRITZBOX_HOST, DEFAULT_FRITZBOX_HOST),
                username=entry.options.get(CONF_FRITZBOX_USER, DEFAULT_FRITZBOX_USER),
                password=entry.options.get(CONF_FRITZBOX_PASSWORD, ""),
                phone_number=entry.options.get(CONF_FRITZBOX_PHONE_NUMBER, ""),
            )
            hass.data[DOMAIN][entry.entry_id]["fritzbox_dialer"] = fritzbox_dialer
            _LOGGER.info("Fritz!Box dialer configured: %s", entry.options.get(CONF_FRITZBOX_HOST))
        except Exception as e:
            _LOGGER.error("Failed to setup Fritz!Box dialer: %s", e)

    # Register services
    await async_setup_services(hass, siedle)

    # Reload integration when options change (e.g. SIP/FCM settings)
    entry.async_on_unload(entry.add_update_listener(_async_reload_on_options_change))

    async def _stop_connections(_event) -> None:
        """Take no more calls or pushes while Home Assistant shuts down."""
        data = hass.data.get(DOMAIN, {}).get(entry.entry_id, {})
        if data.get("sip_manager"):
            await hass.async_add_executor_job(data["sip_manager"].stop)
        if data.get("fcm_handler"):
            await data["fcm_handler"].async_shutdown()

    entry.async_on_unload(
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _stop_connections)
    )

    return True


async def _async_reload_on_options_change(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload the config entry when options are updated via the UI.

    Guard against double-reload: HA 2026.5 may trigger an additional reload after
    OptionsFlow completes. If a reload for this entry is already in progress we skip
    the second trigger instead of racing.
    """
    if entry.entry_id in _reloading_entries:
        _LOGGER.debug("Siedle reload already in progress for %s, skipping duplicate", entry.entry_id)
        return
    _reloading_entries.add(entry.entry_id)
    try:
        _LOGGER.info("Options changed, reloading Siedle integration...")
        await hass.config_entries.async_reload(entry.entry_id)
    finally:
        _reloading_entries.discard(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry):
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    if unload_ok:
        data = hass.data[DOMAIN][entry.entry_id]
        api = data["api"]
        sip_manager = data.get("sip_manager")
        rtp_bridge = data.get("rtp_bridge")
        
        fcm_handler = data.get("fcm_handler")
        fritzbox_dialer = data.get("fritzbox_dialer")

        # One failing step must not keep the others from running — whatever
        # is left behind keeps its threads and sockets until HA restarts.
        steps = [
            ("SIP Call Manager", sip_manager and (lambda: hass.async_add_executor_job(sip_manager.stop))),
            ("RTP Bridge", rtp_bridge and (lambda: hass.async_add_executor_job(rtp_bridge.stop))),
            ("FCM Handler", fcm_handler and fcm_handler.async_shutdown),
            ("Fritz!Box session", fritzbox_dialer and fritzbox_dialer.close),
            ("MQTT", lambda: hass.async_add_executor_job(api.disconnect_mqtt)),
            ("legacy SIP listener", lambda: hass.async_add_executor_job(api.stop_sip_listener)),
            ("legacy FCM listener", lambda: hass.async_add_executor_job(api.stop_fcm_listener)),
        ]
        for name, stop in steps:
            if not stop:
                continue
            try:
                await stop()
            except Exception as e:
                _LOGGER.warning("Error stopping %s during unload: %s", name, e)
        
        hass.data[DOMAIN].pop(entry.entry_id)

        # With the last entry gone the services have nothing left to act on.
        if not any(isinstance(d, dict) for d in hass.data.get(DOMAIN, {}).values()):
            async_unload_services(hass)

    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Clean up all persistent files when the integration is removed."""
    entry_id = entry.entry_id
    ir.async_delete_issue(hass, DOMAIN, f"public_recording_path_{entry_id}")
    files_to_remove = []

    # FCM credentials (old location in config root — clean up legacy file)
    files_to_remove.append(hass.config.path(f".siedle_fcm_{entry_id}.json"))
    # FCM credentials (new location in .storage/)
    files_to_remove.append(hass.config.path(".storage", f"siedle_fcm_{entry_id}.json"))
    files_to_remove.append(hass.config.path(".storage", f"siedle_fcm_received_{entry_id}.json"))

    # Token cache (old location in config root)
    files_to_remove.append(hass.config.path(f".siedle_token_{entry_id}.json"))

    # Token cache (new location in siedle/ subfolder)
    siedle_data_dir = hass.config.path(SIEDLE_DATA_DIR)
    files_to_remove.append(os.path.join(siedle_data_dir, f"token_{entry_id}.json"))

    def _cleanup_files():
        removed = []
        for path in files_to_remove:
            if os.path.exists(path):
                try:
                    os.remove(path)
                    removed.append(path)
                except OSError as err:
                    _LOGGER.warning("Could not remove %s: %s", path, err)

        # Remove siedle/ directory if empty
        if os.path.isdir(siedle_data_dir):
            try:
                if not os.listdir(siedle_data_dir):
                    os.rmdir(siedle_data_dir)
                    removed.append(siedle_data_dir)
            except OSError:
                pass

        return removed

    removed = await hass.async_add_executor_job(_cleanup_files)
    if removed:
        _LOGGER.info("Cleaned up %d file(s) for entry %s: %s", len(removed), entry_id, removed)
    else:
        _LOGGER.debug("No files to clean up for entry %s", entry_id)


def _mqtt_callback(hass: HomeAssistant, entry: ConfigEntry, topic: str, payload: dict):
    """Handle MQTT messages (called from MQTT thread)."""
    _LOGGER.debug("MQTT message: %s - %s", topic, payload)
    
    # Thread-safe: schedule on event loop
    hass.loop.call_soon_threadsafe(
        async_dispatcher_send, hass, SIGNAL_SIEDLE_CONNECTION_UPDATE
    )
    
    # Fire event for automations (thread-safe)
    hass.loop.call_soon_threadsafe(
        hass.bus.async_fire,
        f"{DOMAIN}_event",
        {
            "type": "mqtt",
            "topic": topic,
            "payload": payload,
            "entry_id": entry.entry_id,
        },
    )


def _sip_callback(hass: HomeAssistant, entry: ConfigEntry, event_type: str, data: dict):
    """Handle SIP doorbell events (called from SIP thread) - THIS IS THE MAIN DOORBELL DETECTION!"""
    _LOGGER.info("SIP DOORBELL event: type=%s, data=%s", event_type, data)
    
    # Fire event for automations (thread-safe)
    hass.loop.call_soon_threadsafe(
        hass.bus.async_fire,
        f"{DOMAIN}_event",
        {
            "type": "sip",
            "event_type": event_type,
            "from": data.get("from", ""),
            "call_id": data.get("call_id", ""),
            "entry_id": entry.entry_id,
        },
    )
    
    # Fire specific doorbell event (thread-safe)
    ring_merger = hass.data.get(DOMAIN, {}).get(entry.entry_id, {}).get("ring_merger")
    if event_type == "doorbell" and ring_merger:
        event_data = {
            "source": "sip",
            "from": data.get("from", ""),
            "call_id": data.get("call_id", ""),
            "entry_id": entry.entry_id,
        }
        hass.loop.call_soon_threadsafe(
            ring_merger.sip,
            lambda: hass.bus.async_fire(f"{DOMAIN}_doorbell", event_data),
        )


def _sip_doorbell_callback(hass: HomeAssistant, entry: ConfigEntry, data: dict,
                           ring_merger: RingMerger):
    """
    Handle doorbell events from new SIP Call Manager.
    This callback is called when an INVITE is received from Siedle (doorbell ring).
    """
    _LOGGER.info("DOORBELL ring from: %s", data.get("from", "unknown"))
    
    # Update call history sensor (F4)
    entry_data = hass.data.get(DOMAIN, {}).get(entry.entry_id, {})
    call_history_sensor = entry_data.get("call_history_sensor")
    if call_history_sensor:
        call_history_sensor.start_call(data)
    
    # Trigger Fritz!Box dial (F13)
    fritzbox_dialer = entry_data.get("fritzbox_dialer")
    if fritzbox_dialer:
        asyncio.run_coroutine_threadsafe(
            fritzbox_dialer.dial_and_hangup(ring_duration=30), hass.loop
        )
    
    event_data = {
        "source": "sip",
        "from": data.get("from", ""),
        "call_id": data.get("call_id", ""),
        "caller_id": data.get("caller_id", ""),
        "caller_host": data.get("caller_host", ""),
        "button": data.get("button_name", "default"),
        "entry_id": entry.entry_id,
    }
    # Fire HA event, unless a push already reported this ring (thread-safe)
    hass.loop.call_soon_threadsafe(
        ring_merger.sip,
        lambda: hass.bus.async_fire(f"{DOMAIN}_doorbell", event_data),
    )
    
    # Recording is now handled automatically by SIP Manager when call is answered
    # (see _answer_siedle_call in sip_manager.py)


def _sip_state_callback(hass: HomeAssistant, entry: ConfigEntry, state, data: dict):
    """Handle SIP call state changes (called from SIP thread)."""
    _LOGGER.info("SIP call state changed: %s - %s", state.value if hasattr(state, 'value') else state, data)
    
    # Thread-safe: schedule on event loop
    hass.loop.call_soon_threadsafe(
        async_dispatcher_send, hass, SIGNAL_SIEDLE_CONNECTION_UPDATE
    )
    
    # Update call history sensor (F4)
    entry_data = hass.data.get(DOMAIN, {}).get(entry.entry_id, {})
    call_history_sensor = entry_data.get("call_history_sensor")
    if call_history_sensor:
        state_val = state.value if hasattr(state, 'value') else str(state)
        if state_val in ("connected", "recording"):
            call_history_sensor.call_answered(data=data)
        elif state_val == "idle":
            call_history_sensor.call_ended(data=data)
    
    # Update recording sensor if recording file is available
    if "recording_file" in data:
        recording_file = data["recording_file"]
        recording_sensor = entry_data.get("last_recording_sensor")
        if recording_sensor:
            _LOGGER.debug("Updating recording sensor with file: %s", recording_file)
            recording_sensor.update_recording(recording_file)
    
    # Fire event for automations (thread-safe)
    hass.loop.call_soon_threadsafe(
        hass.bus.async_fire,
        f"{DOMAIN}_call_state",
        {
            "state": state.value if hasattr(state, 'value') else str(state),
            "data": data,
            "entry_id": entry.entry_id,
        },
    )



def _iter_apis(hass: HomeAssistant):
    """Yield every loaded Siedle API instance."""
    for data in hass.data.get(DOMAIN, {}).values():
        if isinstance(data, dict) and data.get("api") is not None:
            yield data["api"]


def _resolve_api(hass: HomeAssistant, contact_id):
    """Pick the API instance that owns *contact_id*.

    Services used to close over the instance of whichever entry registered
    them last, so with two door stations a service call could silently act on
    the wrong one.
    """
    apis = list(_iter_apis(hass))
    if not apis:
        raise HomeAssistantError("No Siedle integration is loaded")
    if contact_id:
        for api in apis:
            try:
                if any(c.get("id") == contact_id for c in api.get_contacts(None)):
                    return api
            except Exception:  # noqa: BLE001 - fall through to the default
                continue
    return apis[0]


async def async_setup_services(hass: HomeAssistant, siedle: Siedle):
    """Setup Siedle services."""
    async def handle_open_door(call):
        """Handle open door service call."""
        contact_id = call.data.get(ATTR_CONTACT_ID)
        # May load the contacts over the network
        api = await hass.async_add_executor_job(_resolve_api, hass, contact_id)
        try:
            await hass.async_add_executor_job(api.openDoor, contact_id)
        except Exception as err:
            raise HomeAssistantError(f"Could not open the door: {err}") from err

    async def handle_toggle_light(call):
        """Handle toggle light service call."""
        contact_id = call.data.get(ATTR_CONTACT_ID)
        # May load the contacts over the network
        api = await hass.async_add_executor_job(_resolve_api, hass, contact_id)
        try:
            await hass.async_add_executor_job(api.turnOnLight, contact_id)
        except Exception as err:
            raise HomeAssistantError(f"Could not switch the door light: {err}") from err

    async def handle_activate_endpoint(call):
        """Handle activate endpoint service call."""
        _LOGGER.info("Endpoint activation requested - press the doorbell button now!")
        api = _resolve_api(hass, None)
        try:
            await hass.async_add_executor_job(api.activate_endpoint)
        except Exception as err:
            raise HomeAssistantError(f"Could not activate the endpoint: {err}") from err

    async def handle_call_door(call):
        """Call the door station without a preceding doorbell press."""
        contact_id = call.data.get(ATTR_CONTACT_ID)
        # May load the contacts over the network
        api = await hass.async_add_executor_job(_resolve_api, hass, contact_id)

        if not await hass.async_add_executor_job(api.door_direct_call_allowed):
            raise HomeAssistantError(
                "Siedle does not allow calling the door station on this "
                "installation (doorDirectCall is not enabled for the endpoint)"
            )

        # Find the door contact and its call number
        try:
            doors = await hass.async_add_executor_job(api.get_contacts)
        except Exception as err:
            raise HomeAssistantError(f"Could not read door contacts: {err}") from err

        door = None
        for contact in doors or []:
            if contact_id and contact.get("id") != contact_id:
                continue
            if (contact.get("phone") or {}).get("callNumber"):
                door = contact
                break
        if door is None:
            raise HomeAssistantError(
                "No callable door station found"
                + (f" for contact {contact_id}" if contact_id else "")
            )

        call_number = door["phone"]["callNumber"]

        sip_manager = None
        for data in hass.data.get(DOMAIN, {}).values():
            if isinstance(data, dict) and data.get("api") is api:
                sip_manager = data.get("sip_manager")
                break
        if sip_manager is None:
            raise HomeAssistantError("SIP is not enabled for this Siedle entry")

        try:
            await hass.async_add_executor_job(sip_manager.call_door, call_number)
        except Exception as err:
            raise HomeAssistantError(f"Could not call the door station: {err}") from err

    async def handle_hangup(call):
        """Handle hangup call service."""
        # Find the SIP manager from any entry
        for entry_id, data in hass.data.get(DOMAIN, {}).items():
            if isinstance(data, dict) and "sip_manager" in data:
                sip_manager = data.get("sip_manager")
                if sip_manager and sip_manager.is_call_active:
                    await hass.async_add_executor_job(sip_manager.hangup)
                    _LOGGER.info("Call hung up via service")
                    return
        _LOGGER.warning("No active call to hang up")

    hass.services.async_register(DOMAIN, SERVICE_OPEN_DOOR, handle_open_door)
    hass.services.async_register(DOMAIN, SERVICE_TOGGLE_LIGHT, handle_toggle_light)
    hass.services.async_register(DOMAIN, "activate_endpoint", handle_activate_endpoint)
    hass.services.async_register(DOMAIN, SERVICE_HANGUP, handle_hangup)
    hass.services.async_register(DOMAIN, SERVICE_CALL_DOOR, handle_call_door)


def async_unload_services(hass: HomeAssistant) -> None:
    """Remove the services once the last entry is gone.

    Leaving them registered kept handlers alive that point at an unloaded
    entry, so calling them failed with a confusing error instead of simply
    not existing.
    """
    for service in (
        SERVICE_OPEN_DOOR,
        SERVICE_TOGGLE_LIGHT,
        "activate_endpoint",
        SERVICE_HANGUP,
        SERVICE_CALL_DOOR,
    ):
        hass.services.async_remove(DOMAIN, service)


class SiedleDataUpdateCoordinator(DataUpdateCoordinator):
    """Class to manage fetching Siedle data."""

    def __init__(self, hass: HomeAssistant, api: Siedle, entry: ConfigEntry):
        """Initialize."""
        self.api = api
        self.entry = entry
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(minutes=5),
        )

    async def _async_update_data(self):
        """Update data via library."""
        if getattr(self.api, "auth_invalid", False):
            # Siedle rejected the grant itself. Polling on regardless only
            # piles more requests onto an endpoint that will keep saying no.
            raise ConfigEntryAuthFailed(
                "Siedle rejected the stored credentials — please re-authenticate"
            )
        try:
            contacts = await self.hass.async_add_executor_job(self.api.get_contacts)
            status = await self.hass.async_add_executor_job(self.api.getStatus)

            sip_registered = False
            ext_sip_registered = False
            call_state = "idle"

            entry_data = self.hass.data.get(DOMAIN, {}).get(self.entry.entry_id, {})
            sip_manager = entry_data.get("sip_manager")
            if sip_manager:
                if hasattr(sip_manager, '_siedle_conn') and sip_manager._siedle_conn:
                    sip_registered = sip_manager._siedle_conn.registered
                if hasattr(sip_manager, '_external_conn') and sip_manager._external_conn:
                    ext_sip_registered = sip_manager._external_conn.registered
                if hasattr(sip_manager, 'state'):
                    call_state = sip_manager.state.value
            
            return {
                "contacts": contacts,
                "status": status,
                "mqtt_connected": self.api.mqtt_connected,
                "sip_registered": sip_registered or self.api.sip_registered,
                "ext_sip_registered": ext_sip_registered,
                "call_state": call_state,
            }
        except Exception as err:
            raise UpdateFailed(f"Error communicating with API: {err}")


QR_SCANNER_HTML = """<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Siedle QR-Code Scanner</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex; flex-direction: column; align-items: center; justify-content: center;
            padding: 20px;
        }
        .container {
            background: white; border-radius: 20px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
            max-width: 500px; width: 100%; overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white; padding: 30px; text-align: center;
        }
        .header h1 { font-size: 24px; margin-bottom: 10px; }
        .header p { font-size: 14px; opacity: 0.9; }
        .content { padding: 30px; }
        #qr-reader {
            width: 100%; border-radius: 10px; overflow: hidden;
            background: #f0f0f0; position: relative;
        }
        #qr-reader video { width: 100%; height: auto; display: block; }
        .status {
            margin-top: 20px; padding: 15px; border-radius: 10px;
            text-align: center; font-size: 14px;
        }
        .status.info { background: #e3f2fd; color: #1976d2; }
        .status.success { background: #e8f5e9; color: #388e3c; }
        .status.error { background: #ffebee; color: #d32f2f; }
        .status.warning { background: #fff3e0; color: #f57c00; }
        .spinner {
            border: 3px solid #f3f3f3; border-top: 3px solid #667eea;
            border-radius: 50%; width: 40px; height: 40px;
            animation: spin 1s linear infinite; margin: 20px auto;
        }
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
        .overlay {
            position: absolute; top: 0; left: 0; right: 0; bottom: 0;
            border: 3px solid #667eea; border-radius: 10px; pointer-events: none;
        }
        .scan-line {
            position: absolute; width: 100%; height: 2px;
            background: linear-gradient(90deg, transparent, #667eea, transparent);
            animation: scan 2s linear infinite;
        }
        @keyframes scan { 0% { top: 0; } 100% { top: 100%; } }
        button {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white; border: none; padding: 12px 30px;
            border-radius: 25px; font-size: 16px; cursor: pointer;
            margin-top: 15px; width: 100%; transition: transform 0.2s;
        }
        button:hover { transform: translateY(-2px); }
        button:active { transform: translateY(0); }
        button:disabled { opacity: 0.5; cursor: not-allowed; }
        .manual-section { margin-top: 20px; display: none; }
        .manual-section .divider {
            text-align: center; margin: 20px 0; color: #999; font-size: 13px;
            display: flex; align-items: center; gap: 10px;
        }
        .manual-section .divider::before,
        .manual-section .divider::after {
            content: ''; flex: 1; height: 1px; background: #ddd;
        }
        .manual-section textarea {
            width: 100%; min-height: 120px; padding: 12px;
            border: 2px solid #ddd; border-radius: 10px;
            font-family: monospace; font-size: 12px;
            resize: vertical; transition: border-color 0.2s;
        }
        .manual-section textarea:focus { outline: none; border-color: #667eea; }
        .manual-section .hint { font-size: 12px; color: #888; margin-top: 8px; line-height: 1.5; }
        .http-warning {
            background: #fff3e0; border: 1px solid #ffcc02; border-radius: 10px;
            padding: 15px; margin-bottom: 15px; font-size: 13px; color: #e65100;
            display: none;
        }
        .http-warning b { color: #bf360c; }
        .tab-bar {
            display: flex; gap: 0; margin-bottom: 15px; border-radius: 10px;
            overflow: hidden; border: 2px solid #667eea;
        }
        .tab-bar button {
            flex: 1; margin: 0; border-radius: 0; padding: 10px; font-size: 14px;
            background: white; color: #667eea; transition: all 0.2s;
        }
        .tab-bar button:hover { transform: none; background: #f0f0ff; }
        .tab-bar button.active {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>&#x1F510; Siedle QR-Code Scanner</h1>
            <p>Scannen Sie Ihren Siedle QR-Code</p>
        </div>
        <div class="content">
            <div id="http-warning" class="http-warning">
                <b>&#x26A0;&#xFE0F; Kein HTTPS:</b> Die Kamera ben&ouml;tigt eine sichere Verbindung (HTTPS).
                Bitte verwenden Sie die manuelle Eingabe unten oder richten Sie HTTPS ein
                (z.B. &uuml;ber Nabu Casa oder einen Reverse Proxy).
            </div>
            <div class="tab-bar" id="tab-bar" style="display: flex;">
                <button id="tab-scan" class="active" onclick="switchTab('scan')">
                    &#x1F4F7; Kamera Scan
                </button>
                <button id="tab-manual" onclick="switchTab('manual')">
                    &#x270D;&#xFE0F; Manuell
                </button>
            </div>
            <div id="scan-section">
                <div id="qr-reader"></div>
                <div id="status" class="status info">
                    <div class="spinner"></div>
                    Kamera wird initialisiert...
                </div>
                <button id="retry-btn" style="display: none;">Erneut versuchen</button>
            </div>
            <div id="manual-section" class="manual-section">
                <div class="divider">QR-Code Inhalt einf&uuml;gen</div>
                <textarea id="qr-input" placeholder="QR-Code Inhalt hier einf&uuml;gen... Scannen Sie den QR-Code mit einer beliebigen QR-App und f&uuml;gen Sie den Text hier ein. Der Inhalt beginnt typischerweise mit {&quot;susUrl&quot;:..."></textarea>
                <div class="hint">
                    &#x1F4A1; <b>So geht's:</b> &Ouml;ffnen Sie eine QR-Scanner App (z.B. die Kamera-App),
                    scannen Sie den Siedle QR-Code und kopieren Sie den erkannten Text.
                    F&uuml;gen Sie ihn dann hier ein.
                </div>
                <button id="submit-manual" onclick="submitManual()">&#x2705; QR-Daten absenden</button>
            </div>
        </div>
    </div>
    <script src="/api/siedle/html5-qrcode.min.js"></script>
    <script>
        var configFlowId = %%CONFIG_FLOW_ID%%;
        var callbackUrl = %%CALLBACK_URL%%;
        var flowNonce = %%NONCE%%;
        var statusDiv = document.getElementById('status');
        var retryBtn = document.getElementById('retry-btn');
        var manualSection = document.getElementById('manual-section');
        var scanSection = document.getElementById('scan-section');
        var tabBar = document.getElementById('tab-bar');
        var httpWarning = document.getElementById('http-warning');
        var html5QrCode = null;
        var isScanning = false;
        var isSecure = window.isSecureContext || location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';

        function switchTab(tab) {
            document.getElementById('tab-scan').className = tab === 'scan' ? 'active' : '';
            document.getElementById('tab-manual').className = tab === 'manual' ? 'active' : '';
            scanSection.style.display = tab === 'scan' ? 'block' : 'none';
            manualSection.style.display = tab === 'manual' ? 'block' : 'none';
        }

        function showManualFallback(showWarning) {
            tabBar.style.display = 'flex';
            if (showWarning) { httpWarning.style.display = 'block'; }
        }

        function showManualOnly() {
            tabBar.style.display = 'flex';
            httpWarning.style.display = 'block';
            switchTab('manual');
        }

        function submitManual() {
            var qrInput = document.getElementById('qr-input').value.trim();
            if (!qrInput) {
                document.getElementById('qr-input').style.borderColor = '#d32f2f';
                return;
            }
            if (!callbackUrl || !configFlowId) {
                manualSection.innerHTML = '<div class="status error">&#x274C; Fehlende Parameter</div>';
                return;
            }
            try { JSON.parse(qrInput); } catch(e) {
                document.getElementById('qr-input').style.borderColor = '#d32f2f';
                manualSection.querySelector('.hint').innerHTML = '<span style="color:#d32f2f">&#x274C; Der eingegebene Text ist kein g&uuml;ltiges JSON. Bitte pr&uuml;fen Sie den QR-Code Inhalt.</span>';
                return;
            }
            var encodedResult = encodeURIComponent(qrInput);
            var redirectUrl = callbackUrl + '?config_flow_id=' + configFlowId + '&nonce=' + flowNonce + '&result=' + encodedResult;
            document.getElementById('submit-manual').disabled = true;
            document.getElementById('submit-manual').textContent = 'Weiterleitung...';
            window.location.href = redirectUrl;
        }

        function updateStatus(message, type, showSpinner) {
            type = type || 'info';
            showSpinner = showSpinner || false;
            statusDiv.className = 'status ' + type;
            statusDiv.innerHTML = showSpinner
                ? '<div class="spinner"></div>' + message
                : message;
        }

        function onScanSuccess(decodedText) {
            if (isScanning) return;
            isScanning = true;
            updateStatus('&#x2705; QR-Code erfolgreich gescannt!', 'success');
            html5QrCode.stop().then(function() {
                if (callbackUrl && configFlowId) {
                    updateStatus('&#x1F504; Weiterleitung zu Home Assistant...', 'info', true);
                    var encodedResult = encodeURIComponent(decodedText);
                    var redirectUrl = callbackUrl + '?config_flow_id=' + configFlowId + '&nonce=' + flowNonce + '&result=' + encodedResult;
                    setTimeout(function() { window.location.href = redirectUrl; }, 1000);
                } else {
                    updateStatus('&#x274C; Fehlende Parameter: callback_url oder config_flow_id', 'error');
                    retryBtn.style.display = 'block';
                }
            }).catch(function(err) { console.error('Error stopping scanner:', err); });
        }

        function onScanError() { }

        function showCameraError(msg) {
            updateStatus(msg, 'error');
            retryBtn.style.display = 'block';
            showManualFallback(false);
        }

        function addOverlay() {
            var reader = document.getElementById('qr-reader');
            var overlay = document.createElement('div');
            overlay.className = 'overlay';
            var scanLine = document.createElement('div');
            scanLine.className = 'scan-line';
            overlay.appendChild(scanLine);
            reader.appendChild(overlay);
        }

        function startScanner() {
            if (!callbackUrl || !configFlowId) {
                updateStatus('&#x274C; Fehler: Fehlende URL-Parameter', 'error');
                retryBtn.style.display = 'block';
                return;
            }
            if (!isSecure) {
                updateStatus('&#x26A0;&#xFE0F; Kamera nicht verf&uuml;gbar (kein HTTPS). Bitte manuelle Eingabe verwenden.', 'warning');
                showManualOnly();
                return;
            }
            if (typeof Html5Qrcode === 'undefined') {
                updateStatus('&#x274C; Der Scanner konnte nicht geladen werden. Bitte manuelle Eingabe verwenden.', 'error');
                switchTab('manual');
                return;
            }
            updateStatus('&#x1F4F7; Kameraberechtigung wird angefordert...', 'info', true);
            retryBtn.style.display = 'none';
            html5QrCode = new Html5Qrcode('qr-reader');
            var config = { fps: 10, qrbox: { width: 250, height: 250 }, aspectRatio: 1.0 };
            html5QrCode.start(
                { facingMode: 'environment' }, config, onScanSuccess, onScanError
            ).then(function() {
                updateStatus('&#x1F4F8; Bereit zum Scannen - Halten Sie den QR-Code vor die Kamera', 'info');
                showManualFallback(false);
                addOverlay();
            }).catch(function(err) {
                console.error('Camera error:', err);
                Html5Qrcode.getCameras().then(function(cameras) {
                    if (cameras && cameras.length > 0) {
                        updateStatus('&#x1F504; Starte Kamera...', 'warning', true);
                        html5QrCode.start(
                            cameras[0].id, config, onScanSuccess, onScanError
                        ).then(function() {
                            updateStatus('&#x1F4F8; Bereit zum Scannen - Halten Sie den QR-Code vor die Kamera', 'info');
                            showManualFallback(false);
                            addOverlay();
                        }).catch(function(err2) {
                            console.error('Fallback camera error:', err2);
                            showCameraError('&#x274C; Kamera konnte nicht gestartet werden.');
                        });
                    } else {
                        showCameraError('&#x274C; Keine Kamera gefunden.');
                    }
                }).catch(function(err2) {
                    console.error('Get cameras error:', err2);
                    showCameraError('&#x274C; Fehler beim Zugriff auf die Kamera: ' + err2);
                });
            });
        }

        retryBtn.addEventListener('click', function() {
            isScanning = false;
            if (html5QrCode) {
                html5QrCode.stop().then(function() { startScanner(); }).catch(function() { startScanner(); });
            } else { startScanner(); }
        });

        window.addEventListener('load', function() { setTimeout(startScanner, 500); });
    </script>
</body>
</html>"""


def _js_literal(value: str) -> str:
    """Render a value as a safe JavaScript string literal.

    The scanner page is served unauthenticated and embeds request data into
    inline JavaScript. json.dumps handles quotes and backslashes; the angle
    brackets and ampersand are escaped as well so a payload cannot close the
    surrounding <script> element.
    """
    return (
        json.dumps(str(value))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _render_scanner_page(config_flow_id: str, callback_url: str, nonce: str) -> str:
    """Fill the scanner page in a single pass.

    One replace() after the other also expanded a placeholder that came in
    with a request value, which broke out of the string and ran as script.
    """
    values = {
        "%%CONFIG_FLOW_ID%%": _js_literal(config_flow_id),
        "%%CALLBACK_URL%%": _js_literal(callback_url),
        "%%NONCE%%": _js_literal(nonce),
    }
    return re.sub("|".join(values), lambda match: values[match.group()], QR_SCANNER_HTML)


class SiedleRecordingView(HomeAssistantView):
    """Serve doorbell recordings to logged-in users (and to signed media URLs)."""

    url = RECORDING_URL
    name = "api:siedle:recordings"

    async def get(self, request, entry_id, filename):
        """Serve one recording of a config entry."""
        from aiohttp import web

        hass = request.app["hass"]
        entry = hass.config_entries.async_get_entry(entry_id)
        if entry is None or entry.domain != DOMAIN:
            raise web.HTTPNotFound
        directory = hass.config.path(
            entry.options.get(CONF_RECORDING_PATH, DEFAULT_RECORDING_PATH), "doorbell"
        )
        path = await hass.async_add_executor_job(recording_file, directory, filename)
        if path is None:
            raise web.HTTPNotFound
        return web.FileResponse(path, headers={"Content-Type": "audio/wav"})


class SiedleQRScannerScriptView(HomeAssistantView):
    """Serve the bundled html5-qrcode library the scanner page loads."""

    url = "/api/siedle/html5-qrcode.min.js"
    name = "api:siedle:qr_scanner_script"
    requires_auth = False

    async def get(self, request):
        """Serve the scanner library from the integration folder."""
        from aiohttp import web

        return web.FileResponse(
            os.path.join(os.path.dirname(__file__), "static", "html5-qrcode.min.js")
        )


class SiedleQRScannerView(HomeAssistantView):
    """Serve the QR code scanner page directly from Home Assistant."""

    url = "/api/siedle/qr_scanner"
    name = "api:siedle:qr_scanner"
    requires_auth = False

    async def get(self, request):
        """Serve the QR scanner HTML page."""
        from aiohttp import web

        config_flow_id = request.query.get("config_flow_id", "")
        nonce = request.query.get("nonce", "")

        # The callback URL is always derived from the request. Taking it from
        # a query parameter (as before) let a crafted link aim this page at a
        # foreign host — and this view is served without authentication.
        scheme = request.headers.get("X-Forwarded-Proto", request.url.scheme)
        host = request.headers.get("X-Forwarded-Host", request.host)
        callback_url = f"{scheme}://{host}/api/siedle/qr_callback"

        try:
            html_content = _render_scanner_page(config_flow_id, callback_url, nonce)
            return web.Response(text=html_content, content_type="text/html")
        except Exception as err:
            _LOGGER.error("Error building QR scanner page: %s", err)
            return web.Response(text="Internal error", status=500)


class SiedleQRCallbackView(HomeAssistantView):
    """Handle QR code callback from external scanner."""

    url = "/api/siedle/qr_callback"
    name = "api:siedle:qr_callback"
    requires_auth = False

    async def get(self, request):
        """Handle GET request from QR scanner redirect."""
        from aiohttp import web

        config_flow_id = request.query.get("config_flow_id")
        nonce = request.query.get("nonce")
        result = request.query.get("result")

        if not config_flow_id or not result or not nonce:
            return web.Response(text="Missing parameters. Please try again.", status=400)

        hass = request.app["hass"]

        # Validate one-time nonce to prevent CSRF on this unauthenticated endpoint
        expected_nonce = hass.data.get("siedle_flow_nonces", {}).get(config_flow_id)
        if not expected_nonce or expected_nonce != nonce:
            _LOGGER.warning("QR callback rejected: invalid or expired nonce for flow %s", config_flow_id)
            return web.Response(text="Invalid or expired token. Please restart the setup.", status=403)

        # Consume the nonce (one-time use)
        hass.data.get("siedle_flow_nonces", {}).pop(config_flow_id, None)

        try:
            # Continue the flow with the QR data
            await hass.config_entries.flow.async_configure(
                flow_id=config_flow_id,
                user_input={"result": result}
            )
            
            # Redirect to Home Assistant config flow UI
            return web.Response(
                text="""
                <html>
                <head>
                    <title>Siedle QR Code Success</title>
                    <script>
                        // Versuche das Fenster zu schließen und zu Home Assistant zurückzukehren
                        setTimeout(function() {
                            window.close();
                            // Falls close nicht funktioniert, redirecte zu HA
                            if (!window.closed) {
                                window.location.href = '/';
                            }
                        }, 2000);
                    </script>
                </head>
                <body style="font-family: Arial, sans-serif; text-align: center; padding: 50px;">
                    <h1>✅ QR Code erfolgreich gescannt!</h1>
                    <p>Die Konfiguration wird fortgesetzt...</p>
                    <p>Dieses Fenster schließt sich automatisch.</p>
                </body>
                </html>
                """,
                content_type="text/html"
            )
                
        except Exception as err:
            _LOGGER.error("Error processing QR callback: %s", err)
            return web.Response(
                text=f"Error processing QR code: {err}",
                status=500
            )

