// cc -g 418.c -nostdlib -Wl,-e_start && ./a.exe 418.c
/* April 18 2026

delay dispatch of op emitting
emit load/store ops
fixup disasm
rel line nums
scrolling
{}s (need 2 more spaces between blocks)
	one for - one for { and one for }
handle 32 bit ops so we can omit the rex prefix and pack more stuff together

would be cool to overlay the code I'm about to write and not actually commit it to memory yet
and i can move around where i want to insert it then press ; to commit it
then the emit cmds can be immediate again cuz they're not actually messing with stuff til i ;
can also use that overlay thing to "pick up" some bytes and move them around
	maybe space+7890 is to pickup that many bytes

*/
typedef          char      i8;
typedef unsigned char      u8;
typedef          short     i16;
typedef unsigned short     u16;
typedef          int       i32;
typedef unsigned int       u32;
typedef          long long i64;
typedef unsigned long long u64;
typedef          float     f32;
typedef          double    f64;

#define offsetof(t, f) (&(((t *)0)->f))
void assert(int value) {
	if(!value) {volatile u8* c = 0; *c = 1;}
}
#pragma function(memset)
void* memset(void* dest, int val, i64 count) {
	u8* bytes = (u8*)dest;
	while(count--) *bytes++ = (u8)val;
	return dest;
}
#pragma function(memcpy)
void* memcpy(void* dest, void* src, i64 n) {
	u8* destBytes = (u8*)dest;
	u8* srcBytes = (u8*)src;
	while(n--) *destBytes++ = *srcBytes++;
	return dest;
}
#pragma function(strcmp)
int strcmp(char* s1, char* s2) {
	while(*s1 && *s2 && *s1 == *s2) {
		s1++;
		s2++;
	}
	return (*s1 == *s2) ? 0 : *s1 - *s2;
}
i64 strtoll(char* str, char** endptr, i32 base) {
	i64 num = 0;
	i64 neg = 0;
	if(*str == '-') { neg = 1; str++; }
	for(; *str; str++) {
		char c = *str;
		     if(c >= '0' && c <= '9') { num *= base; num += c - '0'; }
		else if(c >= 'a' && c <= 'f') { num *= base; num += c - 'a' + 10; }
		else if(c >= 'A' && c <= 'F') { num *= base; num += c - 'A' + 10; }
		else if(c != '_') break;
	}
	if(endptr) *endptr = str;
	if(neg) num = -num;
	return num;
}

//// start windows specific code ////
#ifndef _MSC_VER
static inline u64 __readgsqword(u32 Offset) {
	void *ret;
	__asm__ volatile ("movq	%%gs:%1,%0"
			: "=r" (ret) ,"=m" ((*(volatile u64*) (u64)Offset)));
	return (u64) ret;
}
#endif // _MSC_VER
static inline void* get_kernel32() {
	u8* peb = (u8*)__readgsqword(0x60); // find kernel32 in TEB->PEB->Ldr->ModuleList
	u8* ldr = *(u8**)(peb+0x18);
	u8* module_node = *(u8**)(ldr+0x20);
	u8* dll_base = *(u8**)(module_node+0x20);
	while(dll_base) { // loop through loaded modules looking for kernel32
		u16 dll_name_len = *(u16*)(module_node+0x38);
		u16* dll_name = *(u16**)(module_node+0x40);
		u16* kernel32_name = L"KERNEL32.DLL";
		i32 i = dll_name_len/2 - 1; // length is in bytes, but it's unicode so /2 for num chars
		i32 j = 11; // index of last L in KERNEL32.DLL
		while(j >= 0) { // see if last 11 characters are KERNEL32.DLL (case insensitive)
			if(dll_name[i] != kernel32_name[j] && dll_name[i] != kernel32_name[j] + ('a'-'A'))
				break;
			i--; j--;
		}
		if(j < 0) return dll_base; // found kernel32.dll
		module_node = *(u8**)module_node;
		dll_base = *(u8**)(module_node+0x20);
	}
	return 0; // not found
}

static void* GetProcAddress(u8* handle, char* proc_name, void* (*LoadLibraryA)(char*)) {
	u8* pe_hdr = handle + *(u32*)(handle+0x3C);
	u8* exports_table = handle + *(u32*)(pe_hdr+0x18+0x70);
	u32* names_table = (u32*)(handle + *(u32*)(exports_table+0x20));
	u64 index;
	if(proc_name[0] == '#') { // TODO: test this path
		index = strtoll(proc_name+1, 0, 10);
	}
	else {
		i64 low = 0;
		i64 high = *(i32*)(exports_table+0x18);
		i64 comparison = 0;
		do {
			if(comparison > 0) low = index + 1;
			if(comparison < 0) high = index - 1;
			index = (high + low) / 2;
			char* cur_proc_name = handle + names_table[index];
			comparison = strcmp(proc_name, cur_proc_name);
		} while(comparison != 0 && low != high);
		if(strcmp(proc_name, handle+names_table[index]) != 0)
			return 0;
	}
	u16* ordinal_table = (u16*)(handle + *(u32*)(exports_table+0x24));
	u32* export_address_table = (u32*)(handle + *(u32*)(exports_table+0x1C));
	u8* addr = handle + export_address_table[ordinal_table[index]];
	u32 exports_table_size = *(u32*)(pe_hdr+0x18+0x70+4);
	if(addr < exports_table || addr >= exports_table + exports_table_size)
		return addr;
	char* forward_name = addr;
	u32 dotIdx = 0;
	while(forward_name[dotIdx] != '.') dotIdx += 1;
	char dll_name[256] = {0};
	memcpy(dll_name, forward_name, dotIdx+1);
	dll_name[dotIdx+1] = 'd';
	dll_name[dotIdx+2] = 'l';
	dll_name[dotIdx+3] = 'l';
	void* other_handle = LoadLibraryA(dll_name);
	return GetProcAddress(other_handle, forward_name+dotIdx+1, LoadLibraryA);
}

void* (*VirtualAlloc)         (void* lpAddress, u64 dwSize, u32 flAllocationType, u32 flProtect);
void* (*GetStdHandle)         (u32 nStdHandle);
void* (*CreateFileA)          (char* lpFileName, u32 dwDesiredAccess, u32 dwShareMode, void* lpSecurityAttributes, u32 dwCreationDisposition, u32 dwFlagsAndAttributes, void* hTemplateFile);
int   (*ReadFile)             (void* hFile, void* lpBuffer, u32 nNumberOfBytesToRead, u32* lpNumberOfBytesRead, void* lpOverlapped);
int   (*WriteFile)            (void* hFile, void* lpBuffer, u32 nNumberOfBytesToWrite, u32* lpNumberOfBytesWritten, void* lpOverlapped);
int   (*CloseHandle)          (void* hObject);
void* (*GetModuleHandleA)     (char* lpModuleName);
void* (*LoadLibraryA)         (char* LoadLibraryA);
u16   (*RegisterClassA)       (void *lpWndClass);
void* (*CreateWindowExA)      (u32,char*,char*,u32,int,int,int,int,void*,void*,void*,void*);
u64   (*DefWindowProcA)       (void* hWnd, u32 Msg, u64 wParam, u64 lParam);
void  (*PostQuitMessage)      (int nExitCode);
i32   (*GetMessageA)          (void* lpMsg,void* hWnd,u32 wMsgFilterMin,u32 wMsgFilterMax);
i32   (*PeekMessageA)         (void* lpMsg,void* hWnd,u32 wMsgFilterMin,u32 wMsgFilterMax,u32 wRemoveMsg);
i32   (*TranslateMessage)     (void *lpMsg);
u64   (*DispatchMessageA)     (void *lpMsg);
int   (*GetFileAttributesExA) (char* lpFileName, int fInfoLevelId, void* lpFileInformation);
char* (*GetCommandLineA)      (void);
void  (*ExitProcess)          (u32 uExitCode);
int   (*GetMonitorInfoA)      (void* hMonitor,void* lpmi);
void* (*MonitorFromPoint)     (i32[2],u32 dwFlags);
void* (*BeginPaint)           (void*, void*);
int   (*EndPaint)             (void*, void*);
int   (*StretchDIBits)        (void* hdc, int xDest, int yDest, int DestWidth, int DestHeight, int xSrc, int ySrc, int SrcWidth, int SrcHeight, void *lpBits, void *lpbmi, u32 iUsage, u32 rop);
void* (*GetDC)                (void*);
int   (*ReleaseDC)            (void*, void*);
void* (*LoadCursorA)          (void* hInstance, char* lpCursorName);
void* (*SetCursor)            (void* hCursor);

static inline void link_win() {
	void* kernel32       = get_kernel32();
	LoadLibraryA         = GetProcAddress(kernel32, "LoadLibraryA", 0);
	VirtualAlloc         = GetProcAddress(kernel32, "VirtualAlloc", LoadLibraryA);
	GetModuleHandleA     = GetProcAddress(kernel32, "GetModuleHandleA", LoadLibraryA);
	GetCommandLineA      = GetProcAddress(kernel32, "GetCommandLineA", LoadLibraryA);
	ExitProcess          = GetProcAddress(kernel32, "ExitProcess", LoadLibraryA);
	GetStdHandle         = GetProcAddress(kernel32, "GetStdHandle", LoadLibraryA);
	GetFileAttributesExA = GetProcAddress(kernel32, "GetFileAttributesExA", LoadLibraryA);
	CreateFileA          = GetProcAddress(kernel32, "CreateFileA", LoadLibraryA);
	ReadFile             = GetProcAddress(kernel32, "ReadFile", LoadLibraryA);
	WriteFile            = GetProcAddress(kernel32, "WriteFile", LoadLibraryA);
	CloseHandle          = GetProcAddress(kernel32, "CloseHandle", LoadLibraryA);
	void* user32         = LoadLibraryA("user32.dll");
	RegisterClassA       = GetProcAddress(user32, "RegisterClassA", LoadLibraryA);
	CreateWindowExA      = GetProcAddress(user32, "CreateWindowExA", LoadLibraryA);
	PostQuitMessage      = GetProcAddress(user32, "PostQuitMessage", LoadLibraryA);
	GetMessageA          = GetProcAddress(user32, "GetMessageA", LoadLibraryA);
	PeekMessageA         = GetProcAddress(user32, "PeekMessageA", LoadLibraryA);
	TranslateMessage     = GetProcAddress(user32, "TranslateMessage", LoadLibraryA);
	DispatchMessageA     = GetProcAddress(user32, "DispatchMessageA", LoadLibraryA);
	DefWindowProcA       = GetProcAddress(user32, "DefWindowProcA", LoadLibraryA);
	GetMonitorInfoA      = GetProcAddress(user32, "GetMonitorInfoA", LoadLibraryA);
	MonitorFromPoint     = GetProcAddress(user32, "MonitorFromPoint", LoadLibraryA);
	BeginPaint           = GetProcAddress(user32, "BeginPaint", LoadLibraryA);
	EndPaint             = GetProcAddress(user32, "EndPaint", LoadLibraryA);
	GetDC                = GetProcAddress(user32, "GetDC", LoadLibraryA);
	ReleaseDC            = GetProcAddress(user32, "ReleaseDC", LoadLibraryA);
	LoadCursorA          = GetProcAddress(user32, "LoadCursorA", LoadLibraryA);
	SetCursor            = GetProcAddress(user32, "SetCursor", LoadLibraryA);
	void* gdi32          = LoadLibraryA("gdi32.dll");
	StretchDIBits        = GetProcAddress(gdi32, "StretchDIBits", LoadLibraryA);
}
//// end windows specific code ////

//// start text rendering code ////
u64 bmp_font[94] = {
                          0x1818181800181800ULL,0x3636000000000000ULL,0x00366F36366F3636ULL,0x183E603C067C1818ULL,0x62660C1830664600ULL,0x3C663C6E336E0000ULL,0x0C0C000000000000ULL,
                          /* !                    "                     #                     $                     %                     &                     '                    */
	/* (                    )                     *                     +                     ,                     -                     .                     /                    */
    0x0C18303030180C00ULL,0x30180C0C0C183000ULL,0x00663CFF3C660000ULL,0x0018187E18180000ULL,0x0000000000181830ULL,0x0000007E00000000ULL,0x0000000000181800ULL,0x060C183060C08000ULL,
    0x3C666E7E76663C00ULL,0x0818381818183E00ULL,0x3C66060C30607E00ULL,0x3C66061C06663C00ULL,0x0C1C3C6C7E0C0C00ULL,0x7E607C0606663C00ULL,0x1C30607C66663C00ULL,0x7E060C1830303000ULL,
    /* 0                    1                     2                     3                     4                     5                     6                     7                    */
	/* 8                    9                     :                     ;                     <                     =                     >                     ?                    */
    0x3C66663C66663C00ULL,0x3C66663E060C3800ULL,0x0000181800181800ULL,0x0000181800181830ULL,0x0C18306030180C00ULL,0x00007E00007E0000ULL,0x30180C060C183000ULL,0x3C66060C18001800ULL,
    0x3C667E7E60663C00ULL,0x183C66667E666600ULL,0x7C66667C66667C00ULL,0x3C66606060663C00ULL,0x786C6666666C7800ULL,0x7E60607C60607E00ULL,0x7E60607C60606000ULL,0x3C66606E66663C00ULL,
    /* @                    A                     B                     C                     D                     E                     F                     G                    */
	/* H                    I                     J                     K                     L                     M                     N                     O                    */
    0x6666667E66666600ULL,0x3C18181818183C00ULL,0x1E0C0C0C0C6C3800ULL,0x666C7870786C6600ULL,0x6060606060607E00ULL,0x63777F6B63636300ULL,0x6666767E6E666600ULL,0x3C66666666663C00ULL,
    0x7C66667C60606000ULL,0x3C6666666E3C0600ULL,0x7C66667C6C666600ULL,0x3C60603C06063C00ULL,0x7E18181818181800ULL,0x6666666666663C00ULL,0x66666666663C1800ULL,0x6363636B7F776300ULL,
    /* P                    Q                     R                     S                     T                     U                     V                     W                    */
	/* X                    Y                     Z                     [                     \                     ]                     ^                     _                    */
    0x66663C183C666600ULL,0x6666663C18181800ULL,0x7E060C1830607E00ULL,0x1E18181818181E00ULL,0xC06030180C060200ULL,0x3C0C0C0C0C0C3C00ULL,0x183C664200000000ULL,0x0000000000007E00ULL,
    0x0C18300000000000ULL,0x003C067E663E0000ULL,0x60607C6666667C00ULL,0x003C666060663C00ULL,0x06063E6666663E00ULL,0x003C667E60663C00ULL,0x1C30307C30303000ULL,0x003E66663E063C00ULL,
    /* `                    a                     b                     c                     d                     e                     f                     g                    */
	/* h                    i                     j                     k                     l                     m                     n                     o                    */
    0x60607C6666666600ULL,0x1800381818183C00ULL,0x0C001C0C0C0C6C38ULL,0x6060666C786C6600ULL,0x3818181818183C00ULL,0x00636B7F77636300ULL,0x007C666666666600ULL,0x003C666666663C00ULL,
    0x007C6666667C6060ULL,0x003C6666663E0606ULL,0x007C666060606000ULL,0x003E603C06663C00ULL,0x30307C3030301C00ULL,0x0066666666663E00ULL,0x00666666663C1800ULL,0x0063636B7F776300ULL,
    /* p                    q                     r                     s                     t                     u                     v                     w                    */
	/* x                    y                     z                     {                     |                     }                     ~                    */
    0x00663C183C666600ULL,0x006666663E063C00ULL,0x007E0C1830607E00ULL,0x0E18181818180E00ULL,0x1818180018181800ULL,0x7018181818187000ULL,0x324C000000000000ULL
};
void render_char(u32* buf, i32 w, i32 h, i32 x, i32 y, char c, u32 color, i32 scale) {
	if(c<'!'||c>'~') return;
	u64 g=bmp_font[c-'!'];
	for(i32 iy = 0; iy < 8; iy++) {
		for(i32 ix = 0; ix < 8; ix++, g >>= 1) {
			if((g & 1) == 0) continue;
			for(i32 py = 0; py < scale; py++) {
				for(i32 px = 0; px < scale; px++) {
					i32 Y = y + (7 - iy) * scale + py;
					i32 X = x + (7 - ix) * scale + px;
					if((u32)X >= w || (u32)Y >= h) continue;
					buf[Y * w + X]  = color;
				}
			}
		}
	}
}
void render_text(u32 *buf, i32 w, i32 h, i32 x, i32 y, char *s, u32 color, i32 scale){
    for(; *s; s++, x += 8 * scale) render_char(buf, w, h, x, y, *s, color, scale);
}
char hex_digits[] = "0123456789ABCDEF";
void render_hex_byte(u32* buf, i32 w, i32 h, i32 ix, i32 iy, u8 b, u32 color, i32 scale) {
	render_char(buf, w, h, ix+0*scale, iy, hex_digits[(b>>4) & 0xF], color, scale);
	render_char(buf, w, h, ix+8*scale, iy, hex_digits[(b>>0) & 0xF], color, scale);
}
//// end text rendering code ////

u8* bbuf = 0;
i32 cw = 24;
i32 cursor_i = 0x170;
i32 operand_i = 0;
//// start hexchord handling code ////
u8 hexchord_shift_map[] = { // [ref] 112.c for hexchord groups idea
	/*  ,   -   .   /   0   1   2   3   4   5   6   7   8   9   :   ;   <   =   >   ?   */
	   58, -1, 57, 56, 32,  3,  2,  1,  0,  4, 36, 35, 34, 33, -1, 48, -1, -1, -1, -1,
	/*  @   A   B   C   D   E   F   G   H   I   J   K   L   M   N   O   P   Q   R   S   T   U   V   W   X   Y   Z   */
	   -1, 19, 28, 25, 17,  9, 16, 20, 52, 42, 51, 50, 49, 59, 60, 41, 40, 11,  8, 18, 12, 43, 24, 10, 26, 44, 27,
};
u64 cur_hexchords = 0x1010101010101010;
u64 held_hexchords = 0;
u64 chordgroup_value(u64 chordgroup) {
	return (cur_hexchords >> (chordgroup<<3)) & 0xFF;
}
void hexchord_update(u8 shift_amt, u8 keydown, u64 modifiers_held) {
	u64 chordgroup_shift = shift_amt & 0xF8;
	u64 mask = 0x1FULL << chordgroup_shift;
	if(keydown) {
		if((held_hexchords & mask) == 0) { // apply modifiers on start
			cur_hexchords &= ~(0xFFULL << chordgroup_shift);
			cur_hexchords |= (modifiers_held & 7) << (chordgroup_shift+5);
		}
		cur_hexchords |= 1ULL << shift_amt; // set bit
		held_hexchords |= 1ULL << shift_amt;
		u64 chordgroup = (chordgroup_shift >> 3);

		if(chordgroup == 6) {
			u64 cv = chordgroup_value(6);
			     if(cv == 0x10) { cursor_i -= 4; } // left
			else if(cv == 0x08) { cursor_i += cw; } // down
			else if(cv == 0x04) { cursor_i -= cw; } // up
			else if(cv == 0x02) { cursor_i += 4; } // right
			else if(cv == 0x30) { cursor_i -= 1; } // alt left
			else if(cv == 0x22) { cursor_i += 1; } // alt right
			else if(cv == 0x28) { cursor_i += cw*4; } // alt down
			else if(cv == 0x24) { cursor_i -= cw*4; } // alt up
		}
	}
	else {
		held_hexchords &= ~(1ULL << shift_amt); // clear bit
		if((held_hexchords & mask) != 0) return; // wait to dispatch non-immediate chords until all keys in hexgroup are up
		u64 chordgroup = (chordgroup_shift >> 3);
		if(chordgroup == 7) {
			u64 cv = chordgroup_value(7);
			if(cv == 0x0C) ExitProcess(0);
		}

		u64 t = chordgroup_value(5);
		u64* p8 = (u64*)(bbuf + cursor_i);
		u32* p4 = (u32*)(bbuf + cursor_i);

		if(chordgroup == 4) { // fill padding
			u64 cv = chordgroup_value(4);
			if(cv == 0x1) { *p8 = (*p8 & 0xFFFFFFFFFFFFFF00) | 0x48; }
			if(cv == 0x2) { *p8 = (*p8 & 0xFFFFFFFFFFFF0000) | 0x4848; }
			if(cv == 0x3) { *p8 = (*p8 & 0xFFFFFFFFFF000000) | 0x484848; }
			if(cv == 0x4) { *p8 = (*p8 & 0xFFFFFFFF00000000) | 0x48484848; }
			if(cv == 0x5) { *p8 = (*p8 & 0xFFFFFF0000000000) | 0x4848484848; }
			if(cv == 0x6) { *p8 = (*p8 & 0xFFFF000000000000) | 0x484848484848; }
			if(cv == 0x7) { *p8 = (*p8 & 0xFF00000000000000) | 0x48484848484848; }
			if(cv == 0x8) { *p8 = (*p8 & 0x0000000000000000) | 0x4848484848484848; }
		}

		if(chordgroup == 0) { // operand
			u64 cv = chordgroup_value(0);
			cv &= 0xF;
			// TODO: use hjkl to select operand
		}

		if(chordgroup == 1) { // load/store ops
			u64 cv = chordgroup_value(1);
			// using the in-hand thing would be good here maybe
				 if((cv & 0x01) == 0x01) { *p4 = (*p4 & 0x00000000) | 0x007F8B4D; }
			else if((cv & 0x02) == 0x02) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000BF8B4D; }
			else if((cv & 0x03) == 0x03) { *p8 = (*p8 & 0xFF00000000000000) | 0x000000003D8B4C; }
			else if((cv & 0x04) == 0x04) { *p4 = (*p4 & 0x00000000) | 0xFF3C8B4F; }
			else if((cv & 0x05) == 0x05) { *p8 = (*p8 & 0xFFFFFF0000000000) | 0x00FF7C8B4F; }
			else if((cv & 0x06) == 0x06) { *p8 = (*p8 & 0x0000000000000000) | 0x00000000FFBC8B4F; }
			else if((cv & 0x07) == 0x07) { *p4 = (*p4 & 0xFF000000) | 0x3F8B4D; }
			if((t & 3) == 3 && (cv & 0x8)) {
				// TODO: just change the opcode from 8B to 89
				     if(cv == 0x09) { *p4 = (*p4 & 0x00000000) | 0x007F8B4D; }
				else if(cv == 0x0A) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000BF8B4D; }
				else if(cv == 0x0B) { *p8 = (*p8 & 0xFF00000000000000) | 0x000000003D8B4C; }
				else if(cv == 0x0C) { *p4 = (*p4 & 0x00000000) | 0xFF3C8B4F; }
				else if(cv == 0x0D) { *p8 = (*p8 & 0xFFFFFF0000000000) | 0x00FF7C8B4F; }
				else if(cv == 0x0E) { *p8 = (*p8 & 0x0000000000000000) | 0x00000000FFBC8B4F; }
				else if(cv == 0x0F) { *p4 = (*p4 & 0xFF000000) | 0x3F8B4D; }
			}
		}

		if(chordgroup == 2) { // math ops
			u64 cv = chordgroup_value(2);
			     if(cv == 0x08) { *p4 = (*p4 & 0xFF000000) | 0xFF014D; }
			else if(cv == 0x04) { *p4 = (*p4 & 0xFF000000) | 0xFF294D; }
			else if(cv == 0x02) { *p4 = (*p4 & 0xFF000000) | 0xFFF749; }
			else if(cv == 0x01) { *p4 = 0xFFAF0F4D; }
			else if(cv == 0x06) { *p4 = (*p4 & 0xFF000000) | 0xFF094D; }
			else if(cv == 0x09) { *p4 = (*p4 & 0xFF000000) | 0xFF314D; }
			else if(cv == 0x0F) { *p4 = (*p4 & 0xFF000000) | 0xFF214D; }
			else if(cv == 0x0A) { *p4 = (*p4 & 0xFF000000) | 0xF7F749; }
			else if(cv == 0x0C) { *p4 = (*p4 & 0xFF000000) | 0xE7D349; }
			else if(cv == 0x03) { *p4 = (*p4 & 0xFF000000) | 0xFFD349; }
			else if(cv == 0x0B) { *p4 = (*p4 & 0xFF000000) | 0xEFD349; }
			else if(cv == 0x0E) { *p4 = (*p4 & 0xFF000000) | 0xDFF749; }
			else if(cv == 0x07) { *p4 = (*p4 & 0xFF000000) | 0xD7F749; }
			if((t & 0x3) >= 2) {
				     if(cv == 0x28) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000C78149; }
				else if(cv == 0x24) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000EF8149; }
				else if(cv == 0x21) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000FF694D; }
				else if(cv == 0x26) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000CF8149; }
				else if(cv == 0x29) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000F78149; }
				else if(cv == 0x2F) { *p8 = (*p8 & 0xFF00000000000000) | 0x00000000E78149; }
				else if(cv == 0x2E) { *p4 = (*p4 & 0xFF000000) | 0xFF394D; }
				else if(cv == 0x27) { *p4 = (*p4 & 0xFF000000) | 0xFF854D; }
			}
			else {
				     if(cv == 0x28) { *p4 = 0x00C78349; }
				else if(cv == 0x24) { *p4 = 0x00EF8349; }
				else if(cv == 0x21) { *p4 = 0x00FF6B4D; }
				else if(cv == 0x26) { *p4 = 0x00CF8349; }
				else if(cv == 0x29) { *p4 = 0x00F78349; }
				else if(cv == 0x2F) { *p4 = 0x00E78349; }
				else if(cv == 0x2C) { *p4 = 0x00E7C149; }
				else if(cv == 0x23) { *p4 = 0x00FFC149; }
				else if(cv == 0x2B) { *p4 = 0x00EFC149; }
				else if(cv == 0x2E) { *p4 = 0x00FF834D; }
			}
		}

		if(chordgroup == 3) { // cmp/branch ops
			u64 cv = chordgroup_value(3);
			if((t & 0x3) >= 2) {
				if(cv == 0x8)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x000000008C0F; }
				if(cv == 0x1)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x000000008F0F; }
				if(cv == 0xC)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x000000008E0F; }
				if(cv == 0x3)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x000000008D0F; }
				if(cv == 0x4)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000820F; }
				if(cv == 0x2)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000870F; }
				if(cv == 0xA)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000860F; }
				if(cv == 0x5)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000830F; }
				if(cv == 0x9)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000850F; }
				if(cv == 0x6)  { *p8 = (*p8 & 0xFFFF000000000000) | 0x00000000840F; }
				if(cv == 0xF)  { *p8 = (*p8 & 0xFFFFFF0000000000) | 0x00000000E9; }
				if(cv == 0xD)  { *p8 = (*p8 & 0xFFFFFF0000000000) | 0x00000000E8; }
				if(cv == 0xB)  { *p4 = (*p4 & 0xFFFF0000) | 0x050F; }
			}
			else {
				if(cv == 0x8)  { *p4 = (*p4 & 0xFFFF0000) | 0x007C; }
				if(cv == 0x1)  { *p4 = (*p4 & 0xFFFF0000) | 0x007F; }
				if(cv == 0xC)  { *p4 = (*p4 & 0xFFFF0000) | 0x007E; }
				if(cv == 0x3)  { *p4 = (*p4 & 0xFFFF0000) | 0x007D; }
				if(cv == 0x4)  { *p4 = (*p4 & 0xFFFF0000) | 0x0072; }
				if(cv == 0x2)  { *p4 = (*p4 & 0xFFFF0000) | 0x0077; }
				if(cv == 0xA)  { *p4 = (*p4 & 0xFFFF0000) | 0x0076; }
				if(cv == 0x5)  { *p4 = (*p4 & 0xFFFF0000) | 0x0073; }
				if(cv == 0x9)  { *p4 = (*p4 & 0xFFFF0000) | 0x0075; }
				if(cv == 0x6)  { *p4 = (*p4 & 0xFFFF0000) | 0x0074; }
				if(cv == 0xF)  { *p4 = 0x0000E966; }
				if(cv == 0xD)  { *p4 = 0x0000E866; }
				if(cv == 0xB)  { *p4 = (*p4 & 0xFFFF0000) | 0x050F; }
			}
		}


	}
}
//// end hexchord handling code ////

//// start app code ////
void* winclass[9] = {0};
void* window;
void* dc;
u32 mi[10] = { 4*10 };
i32 ptZero[2] = { 0, 0 };
u64 msg[6];
i32 bmih[10] = {0};
u32* pixel_data;
int width = 1920;
int height = 1080;
u64 keycode = 0;
u64 modifiers_held = 0;
u64 character = 0;
u64 uncased_char = 0;

#define KEY_MODIFIER_SPACE (1 << 0)
#define KEY_MODIFIER_SHIFT (1 << 1)
#define KEY_MODIFIER_ALT   (1 << 2)
#define KEY_MODIFIER_CTRL  (1 << 3)
#define KEY_MODIFIER_FN    (1 << 4)
#define KEY_MODIFIER_SUPER (1 << 5)

u8 punct_remap[0xDE - 0xBA + 1]       = ";=,-./`                          [\\]'";
u8 shift_punct_remap[0xDE - 0xBA + 1] = ":+<_>?~                          {|}\"";
u8 shift_num_remap[10] = ")!@#$%^&*(";

u64 Win32EventHandler(void* window, u32 msg, u64 wp, u64 lp) {
	if(msg == 0x0002 || msg == 0x0010) // WM_DESTROY or WM_CLOSE
		ExitProcess(0);
	keycode = wp;
	//mousecode = (wp >> 16) & 0xFFFF;
	u64 alt_was_down  = lp & (1 << 29);
	if(alt_was_down) modifiers_held |= KEY_MODIFIER_ALT; // better for alt+tab handling
	else             modifiers_held &= ~KEY_MODIFIER_ALT;
	character = keycode;
	if(keycode >= 0xBA && keycode <= 0xDE) character = punct_remap[keycode - 0xBA];
	uncased_char = character;
	if(modifiers_held & KEY_MODIFIER_SHIFT) {
		if(keycode >=  '0' && keycode <=  '9') character = shift_num_remap[keycode - '0'];
		if(keycode >= 0xBA && keycode <= 0xDE) character = shift_punct_remap[keycode - 0xBA];
	}
	else {
		if(keycode >= 'A' && keycode <= 'Z') character = keycode + 'a' - 'A';
	}

	if(msg == 0x104 || msg == 0x100) { // syskeydown || keydown
		     if(keycode == ' ')  modifiers_held |= KEY_MODIFIER_SPACE;
		else if(keycode == 0x10) modifiers_held |= KEY_MODIFIER_SHIFT;
		else if(keycode == 0x11) modifiers_held |= KEY_MODIFIER_CTRL;
		if(uncased_char >= ',' && uncased_char <= 'Z' && hexchord_shift_map[uncased_char - ','] != (u8)-1) {
			hexchord_update(hexchord_shift_map[uncased_char - ','], 1, modifiers_held);
		}
		if(keycode == '-') {} // TODO: negate 4-byte immediate
	}
	if(msg == 0x105 || msg == 0x101) { // syskeyup || keyup
		     if(keycode == ' ')  modifiers_held &= ~KEY_MODIFIER_SPACE;
		else if(keycode == 0x10) modifiers_held &= ~KEY_MODIFIER_SHIFT;
		else if(keycode == 0x11) modifiers_held &= ~KEY_MODIFIER_CTRL;
		if(uncased_char >= ',' && uncased_char <= 'Z' && hexchord_shift_map[uncased_char - ','] != (u8)-1) {
			hexchord_update(hexchord_shift_map[uncased_char - ','], 0, modifiers_held);
		}
	}
	return DefWindowProcA(window, msg, wp, lp);
}

static inline u64 file_size(char* filename) {
	u32 fileInfo[9];
	if(!GetFileAttributesExA(filename, 0, &fileInfo)) return 0;
	return ((u64)fileInfo[7] << 32) | fileInfo[8];
}
static inline u32 file_read(char* filename, u8* in_buffer, u32 in_size) {
	void* fin = CreateFileA(filename, 0x80000000, 0x00000001, 0, 3, 0, 0);
	if(fin == (void*)-1) return 0;
	u32 bytes_read;
	if(!ReadFile(fin, in_buffer, in_size, &bytes_read, 0)) return 0;
	CloseHandle(fin);
	return bytes_read;
}
static inline u32 file_write(char* filename, u8* out_buffer, u32 out_size) {
	void* fout = CreateFileA(filename, 0x40000000, 0, 0, 2, 0, 0);
	if(fout == (void*)-1) return 0;
	u32 bytes_written;
	if(!WriteFile(fout, out_buffer, out_size, &bytes_written, 0) || bytes_written != out_size) return 0;
	CloseHandle(fout);
	return bytes_written;
}

u32 rcs[19] = {
	0xFFAA3345,
	0xFFED1C24,
	0xFFFF7F27,
	0xFFFFF200,
	0xFF22B14C,
	0xFF00A2E8,
	0xFF3F48CC,
	0xFFA349A4,
	0xFFB97A57,
	0xFFFFAEC9,
	0xFFFFC90E,
	0xFFEFE4B0,
	0xFFB5E61D,
	0xFF99D9EA,
	0xFF7092BE,
	0xFFC8BFE7,
	0xFF7F7FCF, // (immediate values)
	0xFFC3C3C3, // (opcodes)
	0xFF777777, // (bytes)
};

u32 rcs2[19] = {
	0xFF880015,
	0xFFED1C24,
	0xFFFF7F27,
	0xFFFFF200,
	0xFF22B14C,
	0xFF00A2E8,
	0xFF3F48CC,
	0xFFA349A4,
	0xFFB97A57,
	0xFFFFAEC9,
	0xFFFFC90E,
	0xFFEFE4B0,
	0xFFB5E61D,
	0xFF99D9EA,
	0xFF7092BE,
	0xFFC8BFE7,
	0xFF7F7FCF, // (immediate values)
	0xFFC3C3C3, // (opcodes)
	0xFF777777, // (bytes)
};

void _start() {
	link_win();
	// create fullscreen window
	winclass[1] = Win32EventHandler;
	winclass[3] = GetModuleHandleA(0);
	winclass[5] = LoadCursorA(0, (char*)32512); // IDC_ARROW
	winclass[8] = "winclass";
	RegisterClassA(&winclass);
	GetMonitorInfoA(MonitorFromPoint(ptZero, 0x00000001), &mi);
	width = mi[3] - mi[1];
	height = mi[4] - mi[2];
	window = CreateWindowExA(0, winclass[8], "title", 0x80000000|0x10000000, mi[1], mi[2], width, height, 0, 0, winclass[3], 0);
	bmih[0] = 4*10;
	bmih[1] = width;
	bmih[2] = -height;
	bmih[3] = 1 | (32<<16);

	i32 bsize = file_size("b.exe");
	bbuf = VirtualAlloc(0, bsize, 0x2000 | 0x1000, 0x40);
	file_read("b.exe", bbuf, bsize);

	pixel_data = VirtualAlloc(0, width*height*4, 0x2000 | 0x1000, 0x40);
	while(1) {
		GetMessageA(&msg, 0, 0, 0); // wait for next input before handling all the rest
		TranslateMessage(&msg);
		DispatchMessageA(&msg);
		while(PeekMessageA(&msg, 0, 0, 0, 0x0001)) {
			TranslateMessage(&msg);
			DispatchMessageA(&msg);
		}
		memset(pixel_data, 0, width*height*4);

		u8 buf[32] = {0};
		buf[0] = ((keycode>>4) & 0xF) + '0' + (((keycode>>4) & 0xF) / 10) * 7;
		buf[1] = ((keycode>>0) & 0xF) + '0' + (((keycode>>0) & 0xF) / 10) * 7;
		buf[2] = ' ';
		buf[3] = character & 0xFF;
		buf[4] = ' ';
		for(int i = 0; i < 8; i++)
			render_hex_byte(pixel_data, width, height, 400 - i*16*2, 50, cur_hexchords >> (i << 3), 0xFFFFFFFF, 2);
		render_text(pixel_data, width, height, 50, 50, buf, 0xFFFFFFFF, 2);
		//render_text(pixel_data, width, height, 100, 100, "THE QUICK BROWN FOX JUMPED OVER THE LAZY DOG `1234567890-=~!@#$%^&*()_+[]\\{}|;':\",./<>?", 0x77777777, 2);

		i32 cz = 16;
		i32 cs = 2;
		i32 rex_i = 0;
		i32 OF_i = 0;
		i32 GS_i = 0;
		i32 skip_disasm_count = 0x170;
		for(i32 i = 0; i < 0x500; i++) {
			u8 b = bbuf[i];
			i32 voff = (i >= 0x170) * cz;
			i32 hoff = cw*cz*2 + cw/4*cz + cz;
			i32 x = (i%cw)*cz*2 + ((i%cw)/4)*cz;
			i32 y = 100 + i/cw*cz + voff;
			render_hex_byte(pixel_data, width, height, x, y, b, rcs[18], cs);
			i32 z = i & ~3;
			i32 ix = (z%cw)*cz*2 + ((z%cw)/4)*cz + hoff;

			if(cursor_i == i) {
				for(i32 k = 0; k < cz*2; k++) {
					for(i32 l = 0; l < cz; l++) {
						pixel_data[(l+y) * width + (k+x)] ^= 0xFFFFFFFF;
					}
				}
			}

			if(skip_disasm_count > 0) { skip_disasm_count -= 1; continue; }

			if(b == 0x3E) continue;
			if((b & 0xF0) == 0x40) { rex_i = i; continue; }
			if(b == 0x0F) { OF_i = i; continue; }
			if(b == 0x65) { GS_i = i; continue; }
			u32 modrm = bbuf[i+1];
			u32 mod   = ((modrm & 0xC0) >> 6);
			u32 reg   = ((bbuf[rex_i] & 0x4) << 1) | ((modrm & 0x38) >> 3);
			u32 rm    = ((bbuf[rex_i] & 0x1) << 3) | ((modrm & 0x07) >> 0);
			u32 sib   = bbuf[i+2];
			u32 scale = ((modrm & 0xC0) >> 6);
			u32 index = ((bbuf[rex_i] & 0x2) << 2) | ((sib & 0x38) >> 3);
			u32 base  = ((bbuf[rex_i] & 0x1) << 3) | ((sib & 0x07) >> 0);
			i32 is_deref = mod != 3;
			i32 sib_used = rm == 0x4 || rm == 0xC;
			i32 rip_used = mod == 0 && (rm == 0x5 || rm == 0xB);
			i32 modrm_used = 0;
			i32 op_ext_used = 0;
			i32 imm_count = 0;
			if(rip_used) imm_count = 4;
			if(sib_used && mod == 0 && (base == 0x5 || base == 0xB)) imm_count = 4;
			if(mod == 1) imm_count = 1;
			if(mod == 2) imm_count = 4;
			i32 imm_start = 1;
			char* opstr = "";

			if(b == 0x8B) { 
				modrm_used = 1;
				if(GS_i == rex_i - 1)              render_text(pixel_data, width, height, ix - 1*cz, y, "g", rcs[17], cs);
				if(!is_deref)                      opstr = "   =";
				else {
					     if(rip_used)              opstr = "r+8@";
					else if( sib_used && mod == 0) opstr = "s 8@";
					else if( sib_used && mod == 1) opstr = "s-8@";
					else if( sib_used && mod == 2) opstr = "s+8@";
					else if(!sib_used && mod == 0) opstr = "  8@";
					else if(!sib_used && mod == 1) opstr = " +8@";
					else if(!sib_used && mod == 2) opstr = "++8@";
				}
			}

			if(b == 0xB7 && OF_i == i - 1) { 
				modrm_used = 1;
				if(!is_deref)                      opstr = "   =";
				else {
					     if(rip_used)              opstr = "r+2@";
					else if( sib_used && mod == 0) opstr = "s 2@";
					else if( sib_used && mod == 1) opstr = "s-2@";
					else if( sib_used && mod == 2) opstr = "s+2@";
					else if(!sib_used && mod == 0) opstr = "  2@";
					else if(!sib_used && mod == 1) opstr = " +2@";
					else if(!sib_used && mod == 2) opstr = "++2@";
				}
			}

			if(b == 0x8D) { 
				modrm_used = 1;
				if(!is_deref)                      opstr = "ERR&";
				else {
					     if(rip_used)              opstr = "r+ &";
					else if( sib_used && mod == 0) opstr = "s  &";
					else if( sib_used && mod == 1) opstr = "s +&";
					else if( sib_used && mod == 2) opstr = "s++&";
					else if(!sib_used && mod == 0) opstr = "l  &";
					else if(!sib_used && mod == 1) opstr = "l +&";
					else if(!sib_used && mod == 2) opstr = "l++&";
				}
			}

			     if(b == 0x01               ) { opstr = "   +";                  modrm_used = 1; }
			else if(b == 0x29               ) { opstr = "   -";                  modrm_used = 1; }
			else if(b == 0xF7 && reg == 7   ) { opstr = "  /%"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xAF && OF_i == i-1) { opstr = "   *";                  modrm_used = 1; }
			else if(b == 0x09               ) { opstr = "   |";                  modrm_used = 1; }
			else if(b == 0x31               ) { opstr = "   ^";                  modrm_used = 1; }
			else if(b == 0x21               ) { opstr = "   &";                  modrm_used = 1; }
			else if(b == 0xF7 && reg == 6   ) { opstr = " u/%"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xD3 && reg == 4   ) { opstr = "  <<"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xD3 && reg == 7   ) { opstr = "  >>"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xD3 && reg == 5   ) { opstr = " u>>"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xF7 && reg == 3   ) { opstr = "  !+"; op_ext_used = 1; modrm_used = 1; }
			else if(b == 0xF7 && reg == 2   ) { opstr = "   ~"; op_ext_used = 1; modrm_used = 1; }

			else if(b == 0x81 && reg == 0   ) { opstr = " 4#+"; op_ext_used = 1; modrm_used = 1; imm_count = 4; }
			else if(b == 0x81 && reg == 5   ) { opstr = " 4#-"; op_ext_used = 1; modrm_used = 1; imm_count = 4; }
			else if(b == 0x69               ) { opstr = " 4#*";                  modrm_used = 1; imm_count = 4; }
			else if(b == 0x81 && reg == 1   ) { opstr = " 4#|"; op_ext_used = 1; modrm_used = 1; imm_count = 4; }
			else if(b == 0x81 && reg == 6   ) { opstr = " 4#^"; op_ext_used = 1; modrm_used = 1; imm_count = 4; }
			else if(b == 0x81 && reg == 4   ) { opstr = " 4#&"; op_ext_used = 1; modrm_used = 1; imm_count = 4; }
			else if(b == 0x39               ) { opstr = " CMP";                  modrm_used = 1; }
			else if(b == 0x85               ) { opstr = "TEST";                  modrm_used = 1; }
                                                                
			else if(b == 0x83 && reg == 0   ) { opstr = "  #+"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0x83 && reg == 5   ) { opstr = "  #-"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0x6B               ) { opstr = "  #*";                  modrm_used = 1; imm_count = 1; }
			else if(b == 0x83 && reg == 1   ) { opstr = "  #|"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0x81 && reg == 6   ) { opstr = "  #^"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0x83 && reg == 4   ) { opstr = "  #&"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0xC1 && reg == 4   ) { opstr = " #<<"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0xC1 && reg == 7   ) { opstr = " #>>"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0xC1 && reg == 5   ) { opstr = "#u>>"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }
			else if(b == 0x83 && reg == 7   ) { opstr = " CMP"; op_ext_used = 1; modrm_used = 1; imm_count = 1; }

			else if(b == 0x8C && OF_i == i-1) { opstr = "  <?";                                  imm_count = 4; }
			else if(b == 0x8F && OF_i == i-1) { opstr = "  >?";                                  imm_count = 4; }
			else if(b == 0x8E && OF_i == i-1) { opstr = " <=?";                                  imm_count = 4; }
			else if(b == 0x8D && OF_i == i-1) { opstr = " >=?";                                  imm_count = 4; }
			else if(b == 0x82 && OF_i == i-1) { opstr = " u<?";                                  imm_count = 4; }
			else if(b == 0x87 && OF_i == i-1) { opstr = " u>?";                                  imm_count = 4; }
			else if(b == 0x86 && OF_i == i-1) { opstr = "u<=?";                                  imm_count = 4; }
			else if(b == 0x83 && OF_i == i-1) { opstr = "u>=?";                                  imm_count = 4; }
			else if(b == 0x85 && OF_i == i-1) { opstr = " !=?";                                  imm_count = 4; }
			else if(b == 0x84 && OF_i == i-1) { opstr = " ==?";                                  imm_count = 4; }

			else if(b == 0x7C               ) { opstr = "  <?";                                  imm_count = 1; }
			else if(b == 0x7F               ) { opstr = "  >?";                                  imm_count = 1; }
			else if(b == 0x7E               ) { opstr = " <=?";                                  imm_count = 1; }
			else if(b == 0x7D               ) { opstr = " >=?";                                  imm_count = 1; }
			else if(b == 0x72               ) { opstr = " u<?";                                  imm_count = 1; }
			else if(b == 0x77               ) { opstr = " u>?";                                  imm_count = 1; }
			else if(b == 0x76               ) { opstr = "u<=?";                                  imm_count = 1; }
			else if(b == 0x73               ) { opstr = "u>=?";                                  imm_count = 1; }
			else if(b == 0x75               ) { opstr = " !=?";                                  imm_count = 1; }
			else if(b == 0x74               ) { opstr = " ==?";                                  imm_count = 1; }

			// TODO: jmp call syscall
			// TODO: load/store


			else if(b == 0xC7) { modrm_used = 1; opstr = " 4#="; imm_count = 4; op_ext_used = 1; }

			else if(b == 0xE9) { opstr = " JMP"; imm_count = 4; }
			else if(b == 0xE8) { opstr = "CALL"; imm_count = 4; }
			else if(b == 0xC3) { opstr = " RET"; imm_count = 0; }
			else               { opstr = "?op?"; }
			render_text(pixel_data, width, height, ix + 0*cz, y, opstr, rcs[17], cs);

			if(modrm_used) {
				if(!op_ext_used)  render_char(pixel_data, width, height, ix + 4*cz, y, hex_digits[reg],   rcs[reg], cs);
				else              render_char(pixel_data, width, height, ix + 4*cz, y, hex_digits[rm],    rcs[rm], cs);
				if(rip_used || op_ext_used) {}
				else if(sib_used) render_char(pixel_data, width, height, ix + 5*cz, y, hex_digits[scale], rcs[16], cs);
				else              render_char(pixel_data, width, height, ix + 5*cz, y, hex_digits[rm],    rcs[rm], cs);
				if(sib_used)      render_char(pixel_data, width, height, ix + 6*cz, y, hex_digits[index], rcs[index], cs);
				if(sib_used)      render_char(pixel_data, width, height, ix + 7*cz, y, hex_digits[base],  rcs[base], cs);
			}
			if(modrm_used) imm_start += 1;
			if(modrm_used && sib_used) imm_start += 1;
			i32 imm_char_start = 9;
			if(!sib_used && imm_count == 1) imm_char_start = 6;
			i32 negative_imm = imm_count == 4 && (bbuf[i+3+imm_start] & 0x80);
			if(negative_imm) render_char(pixel_data, width, height, ix + 8*cz, y, '-',  rcs[16], cs);
			for(i32 j = 0; j < imm_count; j++) {
				if(!negative_imm) render_hex_byte(pixel_data, width, height, ix + j*cz*2 + imm_char_start*cz, y, bbuf[i+j+imm_start], rcs[16], cs);
				else if(j == 0)   render_hex_byte(pixel_data, width, height, ix + j*cz*2 + imm_char_start*cz, y, -bbuf[i+j+imm_start], rcs[16], cs);
				else              render_hex_byte(pixel_data, width, height, ix + j*cz*2 + imm_char_start*cz, y, ~bbuf[i+j+imm_start], rcs[16], cs);
			}
			skip_disasm_count = imm_start + imm_count - 1;

			if(imm_count == 4 && cursor_i >= z + 4 && cursor_i < z + 8) {
				for(i32 k = 0; k < cz*8; k++) {
					for(i32 l = 0; l < cz; l++) {
						pixel_data[(l+y) * width + (k+ix+9*cz)] ^= 0xFFFFFFFF;
					}
				}
			}
			else if(cursor_i >= z && cursor_i < z + 4) {
				for(i32 k = 0; k < cz*8; k++) {
					for(i32 l = 0; l < cz; l++) {
						pixel_data[(l+y) * width + (k+ix)] ^= 0xFFFFFFFF;
					}
				}
			}
		}

		// draw pixel_data to screen
		dc = GetDC(window);
		StretchDIBits(dc, 0, 0, width, height, 0, 0, width, height, pixel_data, &bmih, 0, 0x00CC0020);
		ReleaseDC(window, dc);
	}
	ExitProcess(0);
}
//// end app code ////




