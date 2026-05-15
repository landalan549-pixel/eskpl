<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Models\Dosen;
use App\Models\Mahasiswa;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

class AuthController extends Controller
{
    public function showLogin()
    {
        return view('auth.login', [
            'title' => 'Login',
        ]);
    }

    public function showRegister()
    {
        return view('auth.register', [
            'title' => 'Register',
        ]);
    }

    public function register(Request $request)
    {
        $request->validate([
            'name' => ['required', 'string', 'min:3', 'max:100'],
            'email' => ['required', 'email', 'unique:users,email'],
            'password' => ['required', 'min:6', 'confirmed'],
            'role' => ['required', 'in:admin,dosen,mahasiswa'],
        ], [
            'name.required' => 'Nama lengkap wajib diisi.',
            'name.min' => 'Nama minimal 3 karakter.',
            'email.required' => 'Email wajib diisi.',
            'email.email' => 'Format email tidak valid.',
            'email.unique' => 'Email sudah terdaftar.',
            'password.required' => 'Password wajib diisi.',
            'password.min' => 'Password minimal 6 karakter.',
            'password.confirmed' => 'Konfirmasi password tidak sama.',
            'role.required' => 'Role wajib dipilih.',
        ]);

        DB::beginTransaction();

        try {
            $user = User::create([
                'name' => $request->name,
                'email' => strtolower($request->email),
                'password' => Hash::make($request->password),
                'role' => $request->role,
                'is_active' => true,
            ]);

            if ($request->role === 'dosen') {
                $dataDosen = [
                    'user_id' => $user->id,
                    'prodi_id' => null,
                    'nidn' => 'DSN' . str_pad($user->id, 6, '0', STR_PAD_LEFT),
                    'no_hp' => null,
                ];

                if (Schema::hasColumn('dosen', 'nama')) {
                    $dataDosen['nama'] = $request->name;
                }

                if (Schema::hasColumn('dosen', 'nama_lengkap')) {
                    $dataDosen['nama_lengkap'] = $request->name;
                }

                if (Schema::hasColumn('dosen', 'alamat')) {
                    $dataDosen['alamat'] = null;
                }

                Dosen::create($dataDosen);
            }

            if ($request->role === 'mahasiswa') {
                $dataMahasiswa = [
                    'user_id' => $user->id,
                    'prodi_id' => null,
                    'nim' => 'MHS' . str_pad($user->id, 6, '0', STR_PAD_LEFT),
                    'angkatan' => null,
                ];

                if (Schema::hasColumn('mahasiswa', 'nama')) {
                    $dataMahasiswa['nama'] = $request->name;
                }

                if (Schema::hasColumn('mahasiswa', 'nama_lengkap')) {
                    $dataMahasiswa['nama_lengkap'] = $request->name;
                }

                if (Schema::hasColumn('mahasiswa', 'no_hp')) {
                    $dataMahasiswa['no_hp'] = null;
                }

                if (Schema::hasColumn('mahasiswa', 'alamat')) {
                    $dataMahasiswa['alamat'] = null;
                }

                Mahasiswa::create($dataMahasiswa);
            }

            DB::commit();

            Auth::login($user);

            return redirect()
                ->route('dashboard')
                ->with('success', 'Registrasi berhasil. Selamat datang.');

        } catch (\Exception $e) {
            DB::rollBack();

            return back()
                ->withErrors([
                    'register' => 'Registrasi gagal: ' . $e->getMessage(),
                ])
                ->withInput();
        }
    }

    public function login(Request $request)
    {
        $credentials = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required'],
        ], [
            'email.required' => 'Email wajib diisi.',
            'email.email' => 'Format email tidak valid.',
            'password.required' => 'Password wajib diisi.',
        ]);

        if (Auth::attempt($credentials, $request->boolean('remember'))) {
            $request->session()->regenerate();

            if (!auth()->user()->is_active) {
                Auth::logout();

                return back()
                    ->withErrors([
                        'email' => 'Akun Anda belum aktif.',
                    ])
                    ->onlyInput('email');
            }

            return redirect()->route('dashboard');
        }

        return back()
            ->withErrors([
                'email' => 'Email atau password salah.',
            ])
            ->onlyInput('email');
    }

    public function logout(Request $request)
    {
        Auth::logout();

        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()
            ->route('login')
            ->with('success', 'Berhasil logout.');
    }
}