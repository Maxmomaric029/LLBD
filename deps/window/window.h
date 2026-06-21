#pragma once
#include <windows.h>
#include <d3d11.h>
#include <wrl.h>
#include <chrono>
#include <thread>
#include <dwmapi.h>
#include "../imgui/imgui.h"
#include "../imgui/imgui_impl_win32.h"
#include "../imgui/imgui_impl_dx11.h"
#include "../imgui/imgui_internal.h"
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dwmapi.lib")

using Microsoft::WRL::ComPtr;

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

class c_overlay
{
public:
    c_overlay(HWND target_window = nullptr);
    ~c_overlay();

    bool running;
    bool create();
    void destroy();
    void start();
    void end();
    void set_click_through(bool enable);
    HWND window() const;
    int get_width() const;
    int get_height() const;
    int get_window_x() const;
    int get_window_y() const;

    float desired_fps = 144;

private:
    bool init_window();
    bool init_d3d();
    void cleanup_d3d();
    void create_render_target();
    void cleanup_render_target();
    HWND find_game_window(const wchar_t* window_name);
    void update_overlay_position_and_size();

    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

    HWND m_hWnd;
    HWND m_target_window;
    HINSTANCE m_hInst;

    ComPtr<ID3D11Device> m_pd3dDevice;
    ComPtr<ID3D11DeviceContext> m_pd3dDeviceContext;
    ComPtr<IDXGISwapChain> m_pSwapChain;
    ComPtr<ID3D11RenderTargetView> m_mainRenderTargetView;

    int current_width;
    int current_height;
    int window_x;
    int window_y;
    std::chrono::high_resolution_clock::time_point next_frame_time;
    std::chrono::high_resolution_clock::time_point last_window_check;
};
