// TanksWin32GDI.cpp : простые "танчики" с графикой на Win32 + GDI (без сторонних библиотек)
// Build: MSVC, /SUBSYSTEM:WINDOWS, link with user32.lib gdi32.lib

#define NOMINMAX
#include <windows.h>
#include <vector>
#include <string>
#include <random>
#include <algorithm>
#include <chrono>
#include "tank.h"

static const int TILE = 20;         // размер клетки в пикселях
static const int MAP_W = 32;        // ширина карты в клетках
static const int MAP_H = 22;        // высота карты в клетках
static const int HUD_H = 28;        // высота HUD в пикселях сверху

static const int WIN_W = MAP_W * TILE;
static const int WIN_H = HUD_H + MAP_H * TILE;

enum Dir { UP = 0, RIGHT = 1, DOWN = 2, LEFT = 3 };

struct Bullet {
    int x{}, y{};      // позиция в клетках
    Dir d{ UP };
    bool fromPlayer{ false };
    bool alive{ true };
};

struct Tank {
    int x{}, y{};
    Dir d{ UP };
    int hp{ 1 };
    int cooldown{ 0 };       // кадры
    bool alive{ true };
    bool isPlayer{ false };
};

static std::mt19937& rng() {
    static std::mt19937 gen((unsigned)std::chrono::high_resolution_clock::now().time_since_epoch().count());
    return gen;
}
static int irand(int a, int b) { std::uniform_int_distribution<int> d(a, b); return d(rng()); }

static POINT dirDelta(Dir d) {
    switch (d) {
    case UP: return { 0,-1 };
    case RIGHT: return { 1,0 };
    case DOWN: return { 0,1 };
    case LEFT: return { -1,0 };
    }
    return { 0,0 };
}

enum Cell : unsigned char {
    EMPTY = 0,
    BRICK = 1,
    STEEL = 2,
    WATER = 3,
    GRASS = 4,
    BASE = 5
};

struct Game {
    std::vector<Cell> map;     // MAP_W*MAP_H
    Tank player{};
    std::vector<Tank> enemies;
    std::vector<Bullet> bullets;

    int score = 0;
    int lives = 3;
    int tick = 0;

    bool keys[256]{};
    bool keyUp = false, keyDown = false, keyLeft = false, keyRight = false, keySpace = false;
    bool shootUp = false, shootDown = false, shootLeft = false, shootRight = false;

    bool gameOver = false;

    Cell& at(int x, int y) { return map[y * MAP_W + x]; }
    Cell  at(int x, int y) const { return map[y * MAP_W + x]; }

    bool inBounds(int x, int y) const { return x >= 0 && x < MAP_W && y >= 0 && y < MAP_H; }

    bool isSolid(Cell c) const {
        // BRICK разрушается, STEEL нет, BASE неразрушаема тут
        return (c == BRICK || c == STEEL || c == BASE);
    }

    void reset() {
        map.assign(MAP_W * MAP_H, EMPTY);

        // рамка из стали
        for (int x = 0; x < MAP_W; x++) { at(x, 0) = STEEL; at(x, MAP_H - 1) = STEEL; }
        for (int y = 0; y < MAP_H; y++) { at(0, y) = STEEL; at(MAP_W - 1, y) = STEEL; }

        // случайные кирпичи/вода/трава
        for (int i = 0; i < 220; i++) {
            int x = irand(1, MAP_W - 2), y = irand(1, MAP_H - 2);
            if (x<6 && y>MAP_H - 6) continue;
            int r = irand(0, 99);
            if (r < 70) at(x, y) = BRICK;
            else if (r < 80) at(x, y) = WATER;
            else at(x, y) = GRASS;
        }

        // база
        int bx = 3, by = MAP_H - 4;
        for (int dy = 0; dy < 2; dy++)
            for (int dx = 0; dx < 2; dx++)
                at(bx + dx, by + dy) = BASE;

        // игрок
        player = {};
        player.x = 4; player.y = MAP_H - 6; player.d = UP;
        player.hp = 1; player.cooldown = 0; player.alive = true; player.isPlayer = true;

        enemies.clear();
        bullets.clear();
        score = 0;
        lives = 3;
        tick = 0;
        gameOver = false;

        for (int i = 0; i < 6; i++) spawnEnemy();
    }

    bool tankOccupies(int x, int y, int* enemyIdx = nullptr) const {
        if (player.alive && player.x == x && player.y == y) {
            if (enemyIdx) *enemyIdx = -1;
            return true;
        }
        for (int i = 0; i < (int)enemies.size(); i++) {
            auto const& e = enemies[i];
            if (e.alive && e.x == x && e.y == y) { if (enemyIdx) *enemyIdx = i; return true; }
        }
        return false;
    }

    bool canMoveTo(const Tank& t, int nx, int ny) const {
        if (!inBounds(nx, ny)) return false;
        Cell c = at(nx, ny);
        if (isSolid(c) || c == WATER) return false;

        // танки
        if (t.isPlayer) {
            for (auto& e : enemies) if (e.alive && e.x == nx && e.y == ny) return false;
        }
        else {
            if (player.alive && player.x == nx && player.y == ny) return false;
            for (auto& e : enemies) {
                if (&e == &t) continue;
                if (e.alive && e.x == nx && e.y == ny) return false;
            }
        }
        return true;
    }

    void spawnEnemy() {
        Tank e{};
        e.isPlayer = false;
        e.hp = 1;
        e.cooldown = irand(0, 12);
        e.d = (Dir)irand(0, 3);
        e.alive = true;

        // спавн сверху-справа/центр-справа
        for (int tries = 0; tries < 200; tries++) {
            int x = irand(MAP_W / 2, MAP_W - 3);
            int y = irand(1, MAP_H / 2);
            if (inBounds(x, y) && !isSolid(at(x, y)) && at(x, y) != WATER && !tankOccupies(x, y)) {
                e.x = x; e.y = y; break;
            }
        }
        enemies.push_back(e);
    }

    void fire(const Tank& t, Dir d, bool fromPlayer) {
        Bullet b{};
        b.d = d;
        b.fromPlayer = fromPlayer;
        b.alive = true;

        POINT dd = dirDelta(d);
        b.x = t.x + dd.x;
        b.y = t.y + dd.y;

        if (!inBounds(b.x, b.y)) return;
        bullets.push_back(b);
    }

    bool lineOfSight(int x1, int y1, int x2, int y2, Dir& outDir) const {
        if (x1 == x2) {
            int step = (y2 > y1) ? 1 : -1;
            for (int y = y1 + step; y != y2; y += step) {
                Cell c = at(x1, y);
                if (isSolid(c) || c == WATER) return false;
            }
            outDir = (y2 < y1) ? UP : DOWN;
            return true;
        }
        if (y1 == y2) {
            int step = (x2 > x1) ? 1 : -1;
            for (int x = x1 + step; x != x2; x += step) {
                Cell c = at(x, y1);
                if (isSolid(c) || c == WATER) return false;
            }
            outDir = (x2 > x1) ? RIGHT : LEFT;
            return true;
        }
        return false;
    }

    void tickEnemyAI(Tank& e) {
        if (!e.alive) return;
        if (e.cooldown > 0) e.cooldown--;

        // если видит игрока — иногда стреляет
        if (player.alive) {
            Dir los;
            if (lineOfSight(e.x, e.y, player.x, player.y, los)) {
                e.d = los;
                if (e.cooldown == 0 && irand(0, 100) < 20) {
                    fire(e, e.d, false);
                    e.cooldown = 12;
                    return;
                }
            }
        }

        // случайные повороты
        if (irand(0, 100) < 12) e.d = (Dir)irand(0, 3);

        // движение
        POINT dd = dirDelta(e.d);
        int nx = e.x + dd.x, ny = e.y + dd.y;
        if (canMoveTo(e, nx, ny)) {
            e.x = nx; e.y = ny;
        }
        else {
            e.d = (Dir)irand(0, 3);
            if (e.cooldown == 0 && irand(0, 100) < 8) {
                fire(e, e.d, false);
                e.cooldown = 14;
            }
        }
    }

    void tickBullets() {
        for (auto& b : bullets) {
            if (!b.alive) continue;

            if (!inBounds(b.x, b.y)) { b.alive = false; continue; }

            Cell c = at(b.x, b.y);
            if (c == BRICK) { at(b.x, b.y) = EMPTY; b.alive = false; continue; }
            if (c == STEEL || c == BASE) { b.alive = false; continue; }
            if (c == WATER) { b.alive = false; continue; }

            // попадание в танк
            int enemyIdx = -2;
            bool hit = tankOccupies(b.x, b.y, &enemyIdx);
            if (hit) {
                if (enemyIdx == -1) {
                    // игрок
                    if (!b.fromPlayer && player.alive) {
                        player.hp--;
                        b.alive = false;
                        if (player.hp <= 0) player.alive = false;
                    }
                }
                else {
                    // враг
                    if (b.fromPlayer && enemies[enemyIdx].alive) {
                        enemies[enemyIdx].hp--;
                        b.alive = false;
                        if (enemies[enemyIdx].hp <= 0) {
                            enemies[enemyIdx].alive = false;
                            score += 100;
                        }
                    }
                }
                continue;
            }

            POINT dd = dirDelta(b.d);
            b.x += dd.x;
            b.y += dd.y;
        }

        bullets.erase(std::remove_if(bullets.begin(), bullets.end(),
            [](const Bullet& b) { return !b.alive; }), bullets.end());
    }

    void tickPlayer() {
        if (!player.alive) return;

        if (player.cooldown > 0) player.cooldown--;

        // движение
        if (keys['W']) {
            player.d = UP;
            POINT dd = dirDelta(player.d);
            int nx = player.x + dd.x, ny = player.y + dd.y;
            if (canMoveTo(player, nx, ny)) { player.x = nx; player.y = ny; }
        }
        else if (keys['S']) {
            player.d = DOWN;
            POINT dd = dirDelta(player.d);
            int nx = player.x + dd.x, ny = player.y + dd.y;
            if (canMoveTo(player, nx, ny)) { player.x = nx; player.y = ny; }
        }
        else if (keys['A']) {
            player.d = LEFT;
            POINT dd = dirDelta(player.d);
            int nx = player.x + dd.x, ny = player.y + dd.y;
            if (canMoveTo(player, nx, ny)) { player.x = nx; player.y = ny; }
        }
        else if (keys['D']) {
            player.d = RIGHT;
            POINT dd = dirDelta(player.d);
            int nx = player.x + dd.x, ny = player.y + dd.y;
            if (canMoveTo(player, nx, ny)) { player.x = nx; player.y = ny; }
        }

        auto tryShoot = [&](Dir d) {
            if (player.cooldown == 0) {
                fire(player, d, true);
                player.cooldown = 6;
            }
            };

        // стрельба
        if (shootUp) { tryShoot(UP);    shootUp = false; }
        if (shootRight) { tryShoot(RIGHT); shootRight = false; }
        if (shootDown) { tryShoot(DOWN);  shootDown = false; }
        if (shootLeft) { tryShoot(LEFT);  shootLeft = false; }
        if (keySpace) { tryShoot(player.d); keySpace = false; }
    }

    void tickGame() {
        if (gameOver) return;

        tick++;

        tickPlayer();
        for (auto& e : enemies) tickEnemyAI(e);
        tickBullets();

        // спавн
        int alive = 0;
        for (auto& e : enemies) if (e.alive) alive++;
        if (alive < 5 && irand(0, 100) < 18) spawnEnemy();

        // смерть игрока
        if (!player.alive) {
            lives--;
            if (lives <= 0) {
                gameOver = true;
            }
            else {
                // респаун
                player.alive = true;
                player.hp = 1;
                player.x = 4; player.y = MAP_H - 6; player.d = UP;
                player.cooldown = 18;
            }
        }
    }
};

static Game g;

static HBITMAP g_backBmp = nullptr;
static HDC     g_backDC = nullptr;
static int     g_backW = 0;
static int     g_backH = 0;

static void EnsureBackbuffer(HDC hdc, int w, int h) {
    if (g_backDC && (w == g_backW) && (h == g_backH)) return;

    if (g_backDC) { DeleteDC(g_backDC); g_backDC = nullptr; }
    if (g_backBmp) { DeleteObject(g_backBmp); g_backBmp = nullptr; }

    g_backW = w; g_backH = h;

    g_backDC = CreateCompatibleDC(hdc);
    g_backBmp = CreateCompatibleBitmap(hdc, w, h);
    SelectObject(g_backDC, g_backBmp);
}

static void FillRectColor(HDC dc, int x, int y, int w, int h, COLORREF c) {
    RECT r{ x,y,x + w,y + h };
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
}

static void DrawTextSimple(HDC dc, int x, int y, const std::wstring& s, COLORREF c) {
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, c);
    TextOutW(dc, x, y, s.c_str(), (int)s.size());
}

static void DrawTank(HDC dc, const Tank& t) {
    if (!t.alive) return;
    int px = t.x * TILE;
    int py = HUD_H + t.y * TILE;

    COLORREF body = t.isPlayer ? RGB(40, 170, 255) : RGB(255, 80, 80);
    COLORREF dark = t.isPlayer ? RGB(20, 90, 160) : RGB(170, 40, 40);

    // корпус
    FillRectColor(dc, px + 2, py + 2, TILE - 4, TILE - 4, body);

    // “ствол”
    switch (t.d) {
    case UP:    FillRectColor(dc, px + TILE / 2 - 2, py - 2, 4, 10, dark); break;
    case DOWN:  FillRectColor(dc, px + TILE / 2 - 2, py + TILE - 8, 4, 10, dark); break;
    case LEFT:  FillRectColor(dc, px - 2, py + TILE / 2 - 2, 10, 4, dark); break;
    case RIGHT: FillRectColor(dc, px + TILE - 8, py + TILE / 2 - 2, 10, 4, dark); break;
    }
    // “гусеницы”
    FillRectColor(dc, px, py + 3, 2, TILE - 6, dark);
    FillRectColor(dc, px + TILE - 2, py + 3, 2, TILE - 6, dark);
}

static void DrawBullet(HDC dc, const Bullet& b) {
    if (!b.alive) return;
    if (!g.inBounds(b.x, b.y)) return;
    int px = b.x * TILE;
    int py = HUD_H + b.y * TILE;
    COLORREF c = b.fromPlayer ? RGB(255, 235, 80) : RGB(230, 230, 230);
    FillRectColor(dc, px + TILE / 2 - 2, py + TILE / 2 - 2, 4, 4, c);
}

static void DrawCell(HDC dc, int x, int y, Cell c) {
    int px = x * TILE;
    int py = HUD_H + y * TILE;

    switch (c) {
    case EMPTY:
        // фон
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        break;
    case BRICK:
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        FillRectColor(dc, px + 2, py + 2, TILE - 4, TILE - 4, RGB(180, 90, 50));
        // “кирпичная сетка”
        FillRectColor(dc, px + 2, py + TILE / 2, TILE - 4, 1, RGB(120, 50, 30));
        FillRectColor(dc, px + TILE / 2, py + 2, 1, TILE - 4, RGB(120, 50, 30));
        break;
    case STEEL:
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        FillRectColor(dc, px + 2, py + 2, TILE - 4, TILE - 4, RGB(140, 140, 150));
        FillRectColor(dc, px + 4, py + 4, TILE - 8, TILE - 8, RGB(90, 90, 100));
        break;
    case WATER:
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        FillRectColor(dc, px + 1, py + 1, TILE - 2, TILE - 2, RGB(40, 90, 200));
        break;
    case GRASS:
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        FillRectColor(dc, px + 1, py + 1, TILE - 2, TILE - 2, RGB(40, 170, 80));
        break;
    case BASE:
        FillRectColor(dc, px, py, TILE, TILE, RGB(18, 18, 20));
        FillRectColor(dc, px + 1, py + 1, TILE - 2, TILE - 2, RGB(255, 215, 0));
        FillRectColor(dc, px + 6, py + 6, TILE - 12, TILE - 12, RGB(120, 90, 0));
        break;
    }
}

static void Render(HDC hdc, int clientW, int clientH) {
    EnsureBackbuffer(hdc, clientW, clientH);

    // очистка
    FillRectColor(g_backDC, 0, 0, clientW, clientH, RGB(12, 12, 14));

    // HUD
    FillRectColor(g_backDC, 0, 0, clientW, HUD_H, RGB(22, 22, 26));
    std::wstring hud = L"SCORE: " + std::to_wstring(g.score) +
        L"   LIVES: " + std::to_wstring(g.lives) +
        L"   (WASD move | Arrows/Space shoot | Esc exit)";
    DrawTextSimple(g_backDC, 8, 6, hud, RGB(230, 230, 230));

    // карта
    for (int y = 0; y < MAP_H; y++)
        for (int x = 0; x < MAP_W; x++)
            DrawCell(g_backDC, x, y, g.at(x, y));

    // пули
    for (auto& b : g.bullets) DrawBullet(g_backDC, b);

    // танки
    for (auto& e : g.enemies) DrawTank(g_backDC, e);
    DrawTank(g_backDC, g.player);

    // GAME OVER
    if (g.gameOver) {
        FillRectColor(g_backDC, 0, 0, clientW, clientH, RGB(0, 0, 0));
        std::wstring m1 = L"GAME OVER";
        std::wstring m2 = L"SCORE: " + std::to_wstring(g.score);
        std::wstring m3 = L"Press R to restart, Esc to exit";
        DrawTextSimple(g_backDC, clientW / 2 - 60, clientH / 2 - 24, m1, RGB(255, 80, 80));
        DrawTextSimple(g_backDC, clientW / 2 - 60, clientH / 2 + 0, m2, RGB(230, 230, 230));
        DrawTextSimple(g_backDC, clientW / 2 - 120, clientH / 2 + 24, m3, RGB(200, 200, 200));
    }

    // blit
    BitBlt(hdc, 0, 0, clientW, clientH, g_backDC, 0, 0, SRCCOPY);
}

static void HandleKeyDown(WPARAM vk) {
    if (vk < 256) g.keys[vk] = true;

    if (vk == VK_SPACE) g.keySpace = true;

    // “нажатие” стрелок трактуем как одиночный выстрел
    if (vk == VK_UP)    g.shootUp = true;
    if (vk == VK_RIGHT) g.shootRight = true;
    if (vk == VK_DOWN)  g.shootDown = true;
    if (vk == VK_LEFT)  g.shootLeft = true;
}

static void HandleKeyUp(WPARAM vk) {
    if (vk < 256) g.keys[vk] = false;
}

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hWnd, 1, 16, nullptr); // ~60 FPS
        return 0;

    case WM_TIMER:
        if (!g.gameOver) {
            g.tickGame();
        }
        else {
            if (g.keys['R']) {
                g.reset();
            }
        }
        InvalidateRect(hWnd, nullptr, FALSE);
        return 0;

    case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) PostQuitMessage(0);
        HandleKeyDown(wParam);
        return 0;

    case WM_KEYUP:
        HandleKeyUp(wParam);
        return 0;

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc{}; GetClientRect(hWnd, &rc);
        Render(hdc, rc.right - rc.left, rc.bottom - rc.top);
        EndPaint(hWnd, &ps);
        return 0;
    }

    case WM_DESTROY:
        KillTimer(hWnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

int tank(int argc, wchar_t** argv)
{
    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    // (необязательно) скрыть консоль
    // ShowWindow(GetConsoleWindow(), SW_HIDE);

    HINSTANCE hInst = GetModuleHandleW(nullptr);

    g.reset();

    const wchar_t* CLASS_NAME = L"TanksWin32GDI";

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = CLASS_NAME;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    RegisterClassW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

    RECT r{ 0,0, WIN_W, WIN_H };
    AdjustWindowRect(&r, style, FALSE);

    HWND hWnd = CreateWindowExW(
        0,
        CLASS_NAME,
        L"Tanks (Win32 GDI)",
        style,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        r.right - r.left,
        r.bottom - r.top,
        nullptr,
        nullptr,
        hInst,
        nullptr
    );

    if (!hWnd)
        return -1;

    ShowWindow(hWnd, SW_SHOW);
    UpdateWindow(hWnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_backDC)  DeleteDC(g_backDC);
    if (g_backBmp) DeleteObject(g_backBmp);

    return 0;
}
