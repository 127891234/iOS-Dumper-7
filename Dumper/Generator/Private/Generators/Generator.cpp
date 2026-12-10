
/* Per-property-type subclass offsets. All sub-offsets are relative to the property
	 * base (UProperty or FProperty depending on UE version). */
	Out << "namespace ByteProperty       { constexpr uintptr_t Enum               = " << Off::ByteProperty::Enum << "; }\n";
	Out << "namespace BoolProperty       { constexpr uintptr_t Base               = " << Off::BoolProperty::Base << "; }\n";
	Out << "namespace ObjectProperty     { constexpr uintptr_t PropertyClass      = " << Off::ObjectProperty::PropertyClass << "; }\n";
	Out << "namespace ClassProperty      { constexpr uintptr_t MetaClass          = " << Off::ClassProperty::MetaClass << "; }\n";
	Out << "namespace StructProperty     { constexpr uintptr_t Struct             = " << Off::StructProperty::Struct << "; }\n";
	Out << "namespace ArrayProperty      { constexpr uintptr_t Inner              = " << Off::ArrayProperty::Inner << "; }\n";
	Out << "namespace DelegateProperty   { constexpr uintptr_t SignatureFunction  = " << Off::DelegateProperty::SignatureFunction << "; }\n";
	Out << "namespace MapProperty        { constexpr uintptr_t Base               = " << Off::MapProperty::Base << "; }\n";
	Out << "namespace SetProperty        { constexpr uintptr_t ElementProp        = " << Off::SetProperty::ElementProp << "; }\n";
	Out << "namespace EnumProperty       { constexpr uintptr_t Base               = " << Off::EnumProperty::Base << "; }\n";
	Out << "namespace FieldPathProperty  { constexpr uintptr_t FieldClass         = " << Off::FieldPathProperty::FieldClass << "; }\n";
	Out << "namespace OptionalProperty   { constexpr uintptr_t ValueProperty      = " << Off::OptionalProperty::ValueProperty << "; }\n\n";

	/* Property sizes that vary by UE version / compiler. */
	Out << "namespace PropertySizes\n{\n";
	Out << "    constexpr int32_t DelegateProperty               = " << std::dec << PropertySizes::DelegateProperty << ";\n";
	Out << "    constexpr int32_t FieldPathProperty              = " << PropertySizes::FieldPathProperty << ";\n";
	Out << "    constexpr int32_t MulticastInlineDelegateProperty = " << PropertySizes::MulticastInlineDelegateProperty << ";\n";
	Out << "}\n\n";
	Out << std::hex << std::showbase;

	/* FName resolution helpers (used by SDK's runtime to call AppendString / GetNameEntryFromName). */
	Out << "namespace FNameResolver\n{\n";
	Out << "    constexpr bool      bUsesAppendString          = " << (Off::InSDK::Name::bIsUsingAppendStringOverToString ? "true" : "false") << ";\n";
	Out << "    constexpr bool      bAppendStringInlined       = " << (Off::InSDK::Name::bIsAppendStringInlinedAndUsed ? "true" : "false") << ";\n";
	Out << "    constexpr uintptr_t AppendNameToString_Offset  = " << Off::InSDK::Name::AppendNameToString << ";\n";
	Out << "    constexpr uintptr_t GetNameEntryFromName_Offset = " << Off::InSDK::Name::GetNameEntryFromName << ";\n";
	Out << "}\n\n";

	/* FText layout (used for FText::ToString in the SDK). */
	Out << "namespace FText\n{\n";
	Out << "    constexpr uintptr_t TextSize                = " << Off::InSDK::Text::TextSize << ";\n";
	Out << "    constexpr uintptr_t TextDatOffset           = " << Off::InSDK::Text::TextDatOffset << ";\n";
	Out << "    constexpr uintptr_t InTextDataStringOffset  = " << Off::InSDK::Text::InTextDataStringOffset << ";\n";
	Out << "}\n\n";

	/* Misc UE class field offsets that the SDK references. */
	Out << "namespace ULevel    { constexpr uintptr_t Actors = " << Off::InSDK::ULevel::Actors << "; }\n";
	Out << "namespace UDataTable { constexpr uintptr_t RowMap = " << Off::InSDK::UDataTable::RowMap << "; }\n\n";

	Out << "}  // namespace UEOffsets\n\n";

	Out << "namespace UEPointers\n{\n";
	Out << "    constexpr uintptr_t Names             = " << Addr(Off::InSDK::NameArray::GNames) << ";\n";
	Out << "    constexpr uintptr_t UObjectArray      = " << Addr(Off::InSDK::ObjArray::GObjects) << ";\n";
	Out << "    constexpr uintptr_t ObjObjects        = " << Addr(Off::InSDK::ObjArray::GObjects) << ";\n";
	Out << "    constexpr uintptr_t World             = " << Addr(Off::InSDK::World::GWorld) << ";\n";
	Out << "    constexpr uintptr_t ProcessEvent      = " << Addr(Off::InSDK::ProcessEvent::PEOffset) << ";\n";
	Out << std::dec;
	Out << "    constexpr int32_t  ProcessEventIndex = " << Off::InSDK::ProcessEvent::PEIndex << ";\n";
	Out << "}\n";

	Out.close();
	LogSuccess("DumpUEOffsetsHeader: wrote %s", OutPath.string().c_str());
}
