// Pictures to grey pixels with the Windows Imaging Component, for the QR check. Read only.
#include "image_win.h"

#include <windows.h>
#include <wincodec.h>

#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")

namespace horus::win {

namespace {
template <class T>
struct Ptr {
    T* p = nullptr;
    ~Ptr() { if (p) p->Release(); }
    T** operator&() { return &p; }
    T* operator->() const { return p; }
};
bool fromDecoder(IWICImagingFactory* f, IWICBitmapDecoder* dec, std::vector<uint8_t>& grey, int& width, int& height) {
    Ptr<IWICBitmapFrameDecode> frame;
    if (FAILED(dec->GetFrame(0, &frame))) return false;
    UINT w = 0, h = 0;
    if (FAILED(frame->GetSize(&w, &h)) || w == 0 || h == 0 || static_cast<unsigned long long>(w) * h > 40'000'000ull) return false;
    Ptr<IWICFormatConverter> conv;
    if (FAILED(f->CreateFormatConverter(&conv))) return false;
    if (FAILED(conv->Initialize(frame.p, GUID_WICPixelFormat8bppGray, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))) return false;
    grey.assign(static_cast<size_t>(w) * h, 0);
    if (FAILED(conv->CopyPixels(nullptr, w, static_cast<UINT>(grey.size()), grey.data()))) return false;
    width = static_cast<int>(w);
    height = static_cast<int>(h);
    return true;
}
struct Com {
    bool ok;
    Com() { const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED); ok = SUCCEEDED(hr); }
    ~Com() { if (ok) CoUninitialize(); }
};
}  // namespace

bool loadGrey(const std::wstring& path, std::vector<uint8_t>& grey, int& width, int& height) {
    Com com;
    Ptr<IWICImagingFactory> f;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f.p)))) return false;
    Ptr<IWICBitmapDecoder> dec;
    if (FAILED(f->CreateDecoderFromFilename(path.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &dec))) return false;
    return fromDecoder(f.p, dec.p, grey, width, height);
}

bool loadGreyFromMemory(const std::vector<uint8_t>& bytes, std::vector<uint8_t>& grey, int& width, int& height) {
    if (bytes.empty() || bytes.size() > 200'000'000) return false;
    Com com;
    Ptr<IWICImagingFactory> f;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f.p)))) return false;
    Ptr<IWICStream> st;
    if (FAILED(f->CreateStream(&st))) return false;
    if (FAILED(st->InitializeFromMemory(const_cast<BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size())))) return false;
    Ptr<IWICBitmapDecoder> dec;
    if (FAILED(f->CreateDecoderFromStream(st.p, nullptr, WICDecodeMetadataCacheOnDemand, &dec))) return false;
    return fromDecoder(f.p, dec.p, grey, width, height);
}

}  // namespace horus::win
