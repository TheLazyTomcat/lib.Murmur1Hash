{-------------------------------------------------------------------------------

  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at http://mozilla.org/MPL/2.0/.

-------------------------------------------------------------------------------}
{===============================================================================

  Murmur hash (first version, also known as Murmur1 or MurmurHash1)

    WARNING - implementation was not tested for correctness. It works, but
              whether it produces correct hashes I cannot guarantee.

  Version 1.0 (2026-07-13)

  Last change 2026-07-13

  ©2026 František Milt

  Contacts:
    František Milt: frantisek.milt@gmail.com

  Support:
    If you find this code useful, please consider supporting its author(s) by
    making a small donation using the following link(s):

      https://www.paypal.me/FMilt

  Changelog:
    For detailed changelog and history please refer to this git repository:

      github.com/TheLazyTomcat/Lib.Murmur1Hash

  Dependencies:
    AuxTypes - github.com/TheLazyTomcat/Lib.AuxTypes
    HashBase - github.com/TheLazyTomcat/Lib.HashBase

  Indirect dependencies:
    AuxClasses         - github.com/TheLazyTomcat/Lib.AuxClasses
    AuxExceptions      - github.com/TheLazyTomcat/Lib.AuxExceptions
    ListUtils          - github.com/TheLazyTomcat/Lib.ListUtils
    SimpleCPUID        - github.com/TheLazyTomcat/Lib.SimpleCPUID
    StaticMemoryStream - github.com/TheLazyTomcat/Lib.StaticMemoryStream
    StrRect            - github.com/TheLazyTomcat/Lib.StrRect
    UInt64Utils        - github.com/TheLazyTomcat/Lib.UInt64Utils
    WinFileInfo        - github.com/TheLazyTomcat/Lib.WinFileInfo

===============================================================================}
unit Murmur1Hash;

{$IFDEF FPC}
  {$MODE ObjFPC}
{$ENDIF}
{$H+}

interface

uses
  Classes,
  Auxtypes, HashBase;

{===============================================================================
    Library-specific exceptions
===============================================================================}
type
  EMUR1Exception = class(EHashException);

  EMUR1IncompatibleClass = class(EMUR1Exception);

{===============================================================================
    Common types and constants
===============================================================================}
{
  Bytes in TMurmur1 are, in memory, always ordered from least significant byte
  to most significant byte (little endian).

  Type TMurmur1Sys has no such guarantee and its endianness is system-dependent.
}
type
  TMurmur1 = packed array[0..3] of UInt8;
  PMurmur1 = ^TMurmur1;

  TMurmur1Sys = UInt32;
  PMurmur1Sys = ^TMurmur1Sys;

const
  InitialMurmur1: TMurmur1 = ($00,$00,$00,$00);
  ZeroMurmur1:    TMurmur1 = (0,0,0,0);

{===============================================================================
--------------------------------------------------------------------------------
                                  TMurmur1Hash
--------------------------------------------------------------------------------
===============================================================================}
{===============================================================================
    TMurmur1Hash - class declaration
===============================================================================}
type
  TMurmur1Hash = class(TBufferHash)
  protected
    fSeed:        TMurmur1Sys;
    fMurmurValue: TMurmur1Sys;
    Function GetSeed: TMurmur1; virtual;
    procedure SetSeed(const Value: TMurmur1); virtual;
    Function GeTMurmur1: TMurmur1; virtual;
    procedure CalculateHash(Memory: Pointer; Count: TMemSize); override;
    procedure Initialize; override;
  public
    class Function Murmur1ToSys(Hash: TMurmur1): TMurmur1Sys; virtual;
    class Function Murmur1FromSys(Hash: TMurmur1Sys): TMurmur1; virtual;
    class Function Murmur1ToLE(Hash: TMurmur1): TMurmur1; virtual;
    class Function Murmur1ToBE(Hash: TMurmur1): TMurmur1; virtual;
    class Function Murmur1FromLE(Hash: TMurmur1): TMurmur1; virtual;
    class Function Murmur1FromBE(Hash: TMurmur1): TMurmur1; virtual;
    class Function HashType: THashType; override;
    class Function HashSize: TMemSize; override;
    class Function HashName: String; override;
    class Function HashEndianness: THashEndianness; override;
    class Function HashFinalization: Boolean; override;
    constructor CreateAndInitFrom(Hash: THashBase); overload; override;
    constructor CreateAndInitFrom(Hash: TMurmur1); overload; virtual;
    procedure Init; override;
    Function Compare(Hash: THashBase): Integer; override;
    Function Same(Hash: THashBase): Boolean; override;
    Function AsString: String; override;
    procedure FromString(const Str: String); override;
    procedure FromStringDef(const Str: String; const Default: TMurmur1); reintroduce;
    procedure SaveToStream(Stream: TStream; Endianness: THashEndianness = heDefault); override;
    procedure LoadFromStream(Stream: TStream; Endianness: THashEndianness = heDefault); override;
    property Seed: TMurmur1 read GetSeed write SetSeed;
    property SeedSys: TMurmur1Sys read fSeed write fSeed;
    property Murmur1: TMurmur1 read GetMurmur1;
    property Murmur1Sys: TMurmur1Sys read fMurmurValue;
  end;

{===============================================================================
--------------------------------------------------------------------------------
                              Procedural interface
--------------------------------------------------------------------------------
===============================================================================}
{===============================================================================
    Procedural interface - declaration
===============================================================================}

Function Murmur1ToStr(const Hash: TMurmur1): String;
Function StrToMurmur1(const Str: String): TMurmur1;
Function TryStrToMurmur1(const Str: String; out Hash: TMurmur1): Boolean;
Function StrToMurmur1Def(const Str: String; const Default: TMurmur1): TMurmur1;

Function CompareMurmur1(const A,B: TMurmur1): Integer;
Function SameMurmur1(const A,B: TMurmur1): Boolean;

//------------------------------------------------------------------------------

Function BufferMurmur1(const Seed: TMurmur1; const Buffer; Size: TMemSize): TMurmur1; overload;
Function BufferMurmur1(const Buffer; Size: TMemSize): TMurmur1; overload;

Function AnsiStringMurmur1(const Str: AnsiString): TMurmur1;
Function WideStringMurmur1(const Str: WideString): TMurmur1;
Function StringMurmur1(const Str: String): TMurmur1;

Function StreamMurmur1(Stream: TStream; Count: Int64 = -1): TMurmur1;
Function FileMurmur1(const FileName: String): TMurmur1;

//------------------------------------------------------------------------------
type
  TMurmur1Context = type Pointer;

Function Murmur1_Init(const Seed: TMurmur1): TMurmur1Context; overload;
Function Murmur1_Init: TMurmur1Context; overload;
procedure Murmur1_Update(const Context: TMurmur1Context; const Buffer; Size: TMemSize);
Function Murmur1_Final(var Context: TMurmur1Context; const Buffer; Size: TMemSize): TMurmur1; overload;
Function Murmur1_Final(var Context: TMurmur1Context): TMurmur1; overload;
Function Murmur1_Hash(const Buffer; Size: TMemSize): TMurmur1;

implementation

uses
  SysUtils;

{$IFOPT Q+}
  {$DEFINE OverflowChecks}
{$ELSE}
  {$UNDEF OverflowChecks}
{$ENDIF}
{$IFOPT R+}
  {$DEFINE RangeChecks}
{$ELSE}
  {$UNDEF RangeChecks}
{$ENDIF}

{===============================================================================
    Auxiliary functions
===============================================================================}

Function SwapEndian(Hash: TMurmur1Sys): TMurmur1Sys; overload;
begin
Result := TMurmur1Sys(((Hash and $000000FF) shl 24) or ((Hash and $0000FF00) shl 8) or
                     ((Hash and $00FF0000) shr 8) or ((Hash and $FF000000) shr 24));
end;

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

Function SwapEndian(Hash: TMurmur1): TMurmur1; overload;
begin
Result := TMurmur1(SwapEndian(TMurmur1Sys(Hash)));
end;

//==============================================================================

Function Murmur1Compare(const A,B: TMurmur1Sys): Integer;
begin
If A > B then
  Result := +1
else If A < B then
  Result := -1
else
  Result := 0;
end;

//------------------------------------------------------------------------------

Function Murmur1Same(const A,B: TMurmur1Sys): Boolean;
begin
Result := A = B;
end;

//------------------------------------------------------------------------------

Function Murmur1AsString(const Murmur: TMurmur1Sys): String;
begin
Result := IntToHex(Murmur,8);
end;

//------------------------------------------------------------------------------

Function Murmur1FromString(const Str: String): TMurmur1Sys;
begin
If Length(Str) > 0 then
  begin
    If Str[1] = '$' then
      Result := TMurmur1Sys(StrToInt(Str))
    else
      Result := TMurmur1Sys(StrToInt('$' + Str));
  end
else Result := TMurmur1Hash.Murmur1ToSys(ZeroMurmur1);
end;

{===============================================================================
    Main implementation
===============================================================================}
{$IFDEF OverflowChecks}{$Q-}{$ENDIF}
{$IFDEF RangeChecks}{$R-}{$ENDIF}

Function Murmur1Process(const Seed: TMurmur1Sys; const Buffer; Size: TMemSize): TMurmur1Sys;
const
  MulConst = UInt32($C6A4A793);
  RotConst = 16;
var
  Hash:         TMurmur1Sys;
  CurrentData:  PUInt32;
  ReadBuffer:   UInt32;
begin
Hash := Seed xor (Size * MulConst);
CurrentData := @Buffer;
while Size >= 4 do
  begin
    Hash := Hash + {$IFDEF ENDIAN_BIG}SwapEndian{$ENDIF}(CurrentData^);
    Hash := Hash * MulConst;
    Hash := Hash xor (Hash shr 16);
    Inc(CurrentData);
    Dec(Size,4);
  end;
ReadBuffer := 0;
If Size > 0 then
  begin
    Move(CurrentData^,ReadBuffer,Size);
    Hash := Hash + {$IFDEF ENDIAN_BIG}SwapEndian{$ENDIF}(ReadBuffer);
    Hash := Hash * MulConst;
    Hash := Hash xor (Hash shr RotConst);
  end;
Hash := Hash * MulConst;
Hash := Hash xor (Hash shr 10);
Hash := Hash * MulConst;
Hash := Hash xor (Hash shr 17);
Result := Hash;
end;

{$IFDEF OverflowChecks}{$Q+}{$ENDIF}
{$IFDEF RangeChecks}{$R+}{$ENDIF}
{===============================================================================
--------------------------------------------------------------------------------
                                  TMurmur1Hash
--------------------------------------------------------------------------------
===============================================================================}  
{===============================================================================
    TMurmur1Hash - class implementation
===============================================================================}
{-------------------------------------------------------------------------------
    TMurmur1Hash - protected methods
-------------------------------------------------------------------------------}

Function TMurmur1Hash.GetSeed: TMurmur1;
begin
Result := Murmur1FromSys(fSeed);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.SetSeed(const Value: TMurmur1);
begin
fSeed := Murmur1ToSys(Value);
end;

//------------------------------------------------------------------------------

Function TMurmur1Hash.GeTMurmur1: TMurmur1;
begin
Result := Murmur1FromSys(fMurmurValue);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.CalculateHash(Memory: Pointer; Count: TMemSize);
begin
fMurmurValue := Murmur1Process(fSeed,Memory^,Count);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.Initialize;
begin
inherited;
fSeed := Murmur1ToSys(ZeroMurmur1);
fMurmurValue := Murmur1ToSys(ZeroMurmur1);
end;

{-------------------------------------------------------------------------------
    TMurmur1Hash - public methods
-------------------------------------------------------------------------------}

class Function TMurmur1Hash.Murmur1ToSys(Hash: TMurmur1): TMurmur1Sys;
begin
Result := TMurmur1Sys({$IFDEF ENDIAN_BIG}SwapEndian{$ENDIF}(Hash));
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.Murmur1FromSys(Hash: TMurmur1Sys): TMurmur1;
begin
Result := TMurmur1({$IFDEF ENDIAN_BIG}SwapEndian{$ENDIF}(Hash));
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.Murmur1ToLE(Hash: TMurmur1): TMurmur1;
begin
Result := Hash;
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.Murmur1ToBE(Hash: TMurmur1): TMurmur1;
begin
Result := SwapEndian(Hash);
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.Murmur1FromLE(Hash: TMurmur1): TMurmur1;
begin
Result := Hash;
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.Murmur1FromBE(Hash: TMurmur1): TMurmur1;
begin
Result := SwapEndian(Hash);
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.HashType: THashType;
begin
Result := htHash;
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.HashSize: TMemSize;
begin
Result := SizeOf(TMurmur1);
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.HashName: String;
begin
Result := 'Murmur1';
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.HashEndianness: THashEndianness;
begin
Result := heLittle;
end;

//------------------------------------------------------------------------------

class Function TMurmur1Hash.HashFinalization: Boolean;
begin
Result := True;
end;

//------------------------------------------------------------------------------

constructor TMurmur1Hash.CreateAndInitFrom(Hash: THashBase);
begin
inherited CreateAndInitFrom(Hash);
If Hash is TMurmur1Hash then
  fMurmurValue := TMurmur1Hash(Hash).Murmur1Sys
else
  raise EMUR1IncompatibleClass.CreateFmt('TMurmur1Hash.CreateAndInitFrom: Incompatible class (%s).',[Hash.ClassName]);
end;

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

constructor TMurmur1Hash.CreateAndInitFrom(Hash: TMurmur1);
begin
CreateAndInit;
fMurmurValue := Murmur1ToSys(Hash);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.Init;
begin
inherited;
fMurmurValue := Murmur1ToSys(InitialMurmur1);
end;

//------------------------------------------------------------------------------

Function TMurmur1Hash.Compare(Hash: THashBase): Integer;
begin
If Hash is TMurmur1Hash then
  Result := Murmur1Compare(fMurmurValue,TMurmur1Hash(Hash).Murmur1Sys)
else
  raise EMUR1IncompatibleClass.CreateFmt('TMurmur1Hash.Compare: Incompatible class (%s).',[Hash.ClassName]);
end;

//------------------------------------------------------------------------------

Function TMurmur1Hash.Same(Hash: THashBase): Boolean;
begin
If Hash is TMurmur1Hash then
  Result := Murmur1Same(fMurmurValue,TMurmur1Hash(Hash).Murmur1Sys)
else
  raise EMUR1IncompatibleClass.CreateFmt('TMurmur1Hash.Same: Incompatible class (%s).',[Hash.ClassName]);
end;

//------------------------------------------------------------------------------

Function TMurmur1Hash.AsString: String;
begin
Result := Murmur1AsString(fMurmurValue);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.FromString(const Str: String);
begin
fMurmurValue := Murmur1FromString(Str);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.FromStringDef(const Str: String; const Default: TMurmur1);
begin
inherited FromStringDef(Str,Default);
If not TryFromString(Str) then
  fMurmurValue := Murmur1ToSys(Default);
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.SaveToStream(Stream: TStream; Endianness: THashEndianness = heDefault);
var
  Temp: TMurmur1;
begin
case Endianness of
  heSystem: Temp := {$IFDEF ENDIAN_BIG}Murmur1ToBE{$ELSE}Murmur1ToLE{$ENDIF}(Murmur1FromSys(fMurmurValue));
  heLittle: Temp := Murmur1ToLE(Murmur1FromSys(fMurmurValue));
  heBig:    Temp := Murmur1ToBE(Murmur1FromSys(fMurmurValue));
else
 {heDefault}
  Temp := Murmur1FromSys(fMurmurValue);
end;
Stream.WriteBuffer(Temp,SizeOf(TMurmur1));
end;

//------------------------------------------------------------------------------

procedure TMurmur1Hash.LoadFromStream(Stream: TStream; Endianness: THashEndianness = heDefault);
var
  Temp: TMurmur1;
begin
Temp := ZeroMurmur1;
Stream.ReadBuffer(Temp,SizeOf(TMurmur1));
case Endianness of
  heSystem: fMurmurValue := Murmur1ToSys({$IFDEF ENDIAN_BIG}Murmur1FromBE{$ELSE}Murmur1FromLE{$ENDIF}(Temp));
  heLittle: fMurmurValue := Murmur1ToSys(Murmur1FromLE(Temp));
  heBig:    fMurmurValue := Murmur1ToSys(Murmur1FromBE(Temp));
else
 {heDefault}
  fMurmurValue := Murmur1ToSys(Temp);
end;
end;


{===============================================================================
--------------------------------------------------------------------------------
                              Procedural interface
--------------------------------------------------------------------------------
===============================================================================}
{===============================================================================
    Procedural interface - implementation
===============================================================================}
{-------------------------------------------------------------------------------
    Procedural interface - utility functions
-------------------------------------------------------------------------------}

Function Murmur1ToStr(const Hash: TMurmur1): String;
begin
Result := Murmur1AsString(TMurmur1Hash.Murmur1ToSys(Hash));
end;

//------------------------------------------------------------------------------

Function StrToMurmur1(const Str: String): TMurmur1;
begin
Result := TMurmur1Hash.Murmur1FromSys(Murmur1FromString(Str));
end;

//------------------------------------------------------------------------------

Function TryStrToMurmur1(const Str: String; out Hash: TMurmur1): Boolean;
begin
try
  Hash := TMurmur1Hash.Murmur1FromSys(Murmur1FromString(Str));
  Result := True;
except
  Result := False;
end;
end;

//------------------------------------------------------------------------------

Function StrToMurmur1Def(const Str: String; const Default: TMurmur1): TMurmur1;
begin
If not TryStrToMurmur1(Str,Result) then
  Result := Default;
end;

//------------------------------------------------------------------------------

Function CompareMurmur1(const A,B: TMurmur1): Integer;
begin
Result := Murmur1Compare(TMurmur1Hash.Murmur1ToSys(A),TMurmur1Hash.Murmur1ToSys(B));
end;

//------------------------------------------------------------------------------

Function SameMurmur1(const A,B: TMurmur1): Boolean;
begin
Result := Murmur1Same(TMurmur1Hash.Murmur1ToSys(A),TMurmur1Hash.Murmur1ToSys(B));
end;

{-------------------------------------------------------------------------------
    Procedural interface - processing functions
-------------------------------------------------------------------------------}

Function BufferMurmur1(const Seed: TMurmur1; const Buffer; Size: TMemSize): TMurmur1;
begin
Result := TMurmur1Hash.Murmur1FromSys(Murmur1Process(TMurmur1Hash.Murmur1ToSys(Seed),Buffer,Size));
end;

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

Function BufferMurmur1(const Buffer; Size: TMemSize): TMurmur1;
begin
Result := TMurmur1Hash.Murmur1FromSys(Murmur1Process(TMurmur1Hash.Murmur1ToSys(InitialMurmur1),Buffer,Size));
end;

//------------------------------------------------------------------------------

Function AnsiStringMurmur1(const Str: AnsiString): TMurmur1;
begin
Result := BufferMurmur1(PAnsiChar(Str)^,Length(Str) * SizeOf(AnsiChar));
end;

//------------------------------------------------------------------------------

Function WideStringMurmur1(const Str: WideString): TMurmur1;
begin
Result := BufferMurmur1(PWideChar(Str)^,Length(Str) * SizeOf(WideChar));
end;

//------------------------------------------------------------------------------

Function StringMurmur1(const Str: String): TMurmur1;
begin
Result := BufferMurmur1(PChar(Str)^,Length(Str) * SizeOf(Char));
end;

//------------------------------------------------------------------------------

Function StreamMurmur1(Stream: TStream; Count: Int64 = -1): TMurmur1;
var
  Hasher: TMurmur1Hash;
begin
Hasher := TMurmur1Hash.Create;
try
  Hasher.HashStream(Stream,Count);
  Result := Hasher.Murmur1;
finally
  Hasher.Free;
end;
end;

//------------------------------------------------------------------------------

Function FileMurmur1(const FileName: String): TMurmur1;
var
  Hasher: TMurmur1Hash;
begin
Hasher := TMurmur1Hash.Create;
try
  Hasher.HashFile(FileName);
  Result := Hasher.Murmur1;
finally
  Hasher.Free;
end;
end;

{-------------------------------------------------------------------------------
    Procedural interface - context functions
-------------------------------------------------------------------------------}

Function Murmur1_Init(const Seed: TMurmur1): TMurmur1Context;
begin
Result := TMurmur1Context(TMurmur1Hash.Create);
TMurmur1Hash(Result).Seed := Seed;
TMurmur1Hash(Result).Init;
end;

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

Function Murmur1_Init: TMurmur1Context;
begin
Result := TMurmur1Context(TMurmur1Hash.CreateAndInit);
end;

//------------------------------------------------------------------------------

procedure Murmur1_Update(const Context: TMurmur1Context; const Buffer; Size: TMemSize);
begin
TMurmur1Hash(Context).Update(Buffer,Size);
end;

//------------------------------------------------------------------------------

Function Murmur1_Final(var Context: TMurmur1Context; const Buffer; Size: TMemSize): TMurmur1;
begin
Murmur1_Update(Context,Buffer,Size);
Result := Murmur1_Final(Context);
end;

// - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -

Function Murmur1_Final(var Context: TMurmur1Context): TMurmur1;
begin
TMurmur1Hash(Context).Final;
Result := TMurmur1Hash(Context).Murmur1;
FreeAndNil(TMurmur1Hash(Context));
end;

//------------------------------------------------------------------------------

Function Murmur1_Hash(const Buffer; Size: TMemSize): TMurmur1;
begin
Result := BufferMurmur1(Buffer,Size);
end;

end.
