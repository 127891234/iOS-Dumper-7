void Generator::InitEngineCore()
{
	LogInfo("Initializing Engine Core...");
	ObjectArray::Init();
	/* Per-game FName decryption hooks. Install BEFORE FName::Init.
	 * Pick whichever match the target game; unused hooks default to identity.
	 *
	 *   (1) Raw FNameEntry-bytes transform — header itself is encrypted.
	 *       Returns a (possibly scratch) entry pointer the reader uses instead.
	 * InitNameEntryDecryption([](uint8_t* Entry) -> uint8_t* {
	 *     // ... bytes-in / bytes-out ...
	 *     return Entry;
	 * });
	 *
	 *   (2) Output std::string transform — DeltaForce. Header is plaintext,
	 *       chars are XOR'd. Runs at the tail of FNameEntry::GetString on the
	 *       already-decoded std::string.
	 * InitNameStringDecryption([](std::string Decoded) -> std::string {
	 *     // ... XOR Decoded chars in-place, see DeltaForce example in ReadMe.md ...
	 *     return Decoded;
	 * });
	 *
	 *   (3) TNameEntryArray pointer chain — PUBG (UE 4.17, bIsNamePool == false):
	 * InitNameArrayDecryption([](uintptr_t Start) -> uintptr_t {
	 *     // ... pointer-chain walk, see PUBG example in ReadMe.md ...
	 *     return Start;
	 * });
	 *
	 *   (4) FNamePool pointer indirection — Valorant (UE 4.23+, bIsNamePool == true):
	 * InitNamePoolDecryption([](uintptr_t Start) -> uintptr_t {
	 *     // ... reassemble pointer from scattered bytes ...
	 *     return Start;
	 * });
	 */
	int32 GNamesOff = FindOffsetByIDAPatterns({
		{"? ? ? ? 29 01 15 91 28 21 08 8B", 0}, // HOK: World
	}, "GNames");
	if (GNamesOff != 0)
		FName::Init(GNamesOff, FName::EOffsetOverrideType::GNames, true, "NGR");
	else
		FName::Init();
	Off::Init();
	PropertySizes::Init();
	Off::InSDK::ProcessEvent::InitPE(); //Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::World::InitGWorld(); //Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::Text::InitTextOffsets(); //Must be at this position, relies on offsets initialized in Off::InitPE()

	InitSettings();
	LogSuccess("Engine Core initialized successfully");
}
