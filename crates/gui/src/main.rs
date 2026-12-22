//! Точка входа GUI (Tauri): окно, трей, горячие клавиши и слушатель событий.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // Уже запущено — показываем существующее окно.
            gui_lib::tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .manage(gui_lib::tray::AppState::new())
        .invoke_handler(tauri::generate_handler![
            gui_lib::tray::get_status,
            gui_lib::tray::get_manifest,
            gui_lib::tray::start_bypass,
            gui_lib::tray::start_mix,
            gui_lib::tray::stop_bypass,
            gui_lib::tray::pause_bypass,
            gui_lib::tray::resume_bypass,
            gui_lib::tray::test_strategies,
            gui_lib::tray::cancel_test,
            gui_lib::tray::sniff_domains,
            gui_lib::tray::refresh_page,
            gui_lib::tray::preview_domain_change,
            gui_lib::tray::apply_domain_change,
            gui_lib::tray::rollback_domain_change,
            gui_lib::tray::get_domain_backups,
            gui_lib::tray::get_user_domains,
            gui_lib::tray::get_user_list,
            gui_lib::tray::set_user_list,
            gui_lib::tray::clear_user_list,
            gui_lib::tray::remove_user_domains,
            gui_lib::tray::get_failed_domains,
            gui_lib::tray::record_failed_domain,
            gui_lib::tray::remove_failed_domain,
            gui_lib::tray::clear_failed_domains,
            gui_lib::tray::list_zapret_lists,
            gui_lib::tray::set_service_enabled,
            gui_lib::tray::check_update,
            gui_lib::tray::list_releases,
            gui_lib::tray::stage_update,
            gui_lib::tray::stage_selected_update,
            gui_lib::tray::apply_update,
            gui_lib::tray::uninstall_app,
            gui_lib::tray::probe_host,
            gui_lib::tray::update_rules,
            gui_lib::tray::get_ui_settings,
            gui_lib::tray::save_ui_settings,
            gui_lib::tray::read_clipboard_text,
            gui_lib::link_tip::open_hover_link,
            gui_lib::link_tip::hide_hover_link,
            gui_lib::tray::get_watchdog,
            gui_lib::tray::set_watchdog,
            gui_lib::tray::get_anticheat,
            gui_lib::tray::set_anticheat,
            gui_lib::tray::open_logs,
            gui_lib::tray::get_dns_guard,
            gui_lib::tray::set_dns_guard,
            gui_lib::tray::dns_guard_apply,
            gui_lib::tray::dns_guard_restore,
            gui_lib::tray::dns_guard_repair_backup,
            gui_lib::tray::dns_guard_diagnose,
            gui_lib::tray::get_telegram_proxy,
            gui_lib::tray::set_telegram_proxy,
            gui_lib::tray::regenerate_telegram_proxy_secret,
            gui_lib::tray::copy_telegram_proxy_secret,
            gui_lib::tray::copy_telegram_proxy_link,
            gui_lib::tray::open_telegram_proxy_link,
            gui_lib::tray::quit_app,
        ])
        .setup(|app| {
            gui_lib::tray::setup_tray(app)?;
            gui_lib::tray::setup_hotkeys(app)?;
            gui_lib::link_tip::setup_hover_tip(app.handle())?;
            // Сохранённое состояние выключателя применяется после хоткеев по
            // умолчанию, иначе оно могло бы снять ещё не зарегистрированный ключ.
            gui_lib::tray::restore_ui_settings(app.handle());
            gui_lib::tray::spawn_event_listener(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Закрытие окна сворачивает приложение в трей, а не завершает его:
            // служба продолжает работать, обход не прерывается.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())?;

    Ok(())
}
