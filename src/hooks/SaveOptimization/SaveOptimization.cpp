#include "SaveOptimization.h"

#include "../../RE/WritableStringArray.h"

#include <MinHook.h>
#include <future>

std::future<RE::BSStorage::WriteBuffer> vmSave;

std::vector<RE::BSFixedString> StringTableCache;
boost::unordered_flat_map<const char*, uint32_t> StringTableCacheLookup;

static RE::SaveStorageWrapper* Ctor(void* svWrapperSpace, RE::Win32FileType* fileStream, uint64_t size) {
    static REL::Relocation<void(*)(void* thiz, RE::Win32FileType* file)>Ctor{ RELOCATION_ID(35172, 36062) };
    Ctor(svWrapperSpace, fileStream);
    RE::SaveStorageWrapper* svWrapper = (RE::SaveStorageWrapper*)svWrapperSpace;
    RE::MemoryManager::GetSingleton()->GetThreadScrapHeap()->Deallocate(svWrapper->buffer->startPtr);

    auto&& writebuf = svWrapper->buffer;

	void* rawMem = malloc(size);
    if(!rawMem) {
        logger::critical("Failed to allocate memory for save buffer. Requested size: {} bytes", size);
        *((volatile int*)0xDEAD0002) = 0; //Force a crash to avoid corrupting save data, should be visible in crash logs as well
        return svWrapper;
	}

    writebuf->startPtr = rawMem;
    writebuf->size = size;
    writebuf->curPtr = writebuf->startPtr;
    svWrapper->bWriteToBuffer = true;

    return svWrapper;
}

//MUST SAVE STARTPTR AND FREE THEN ELSEWHERE
static void Dtor(RE::SaveStorageWrapper* svWrapper) {
    auto&& writebuf = svWrapper->buffer;
    writebuf->startPtr = nullptr;
    writebuf->size = 0;
    writebuf->curPtr = nullptr;
    
    static REL::Relocation<void(*)(RE::SaveStorageWrapper*)>Dtor{ RELOCATION_ID(35173, 36063) };
    Dtor(svWrapper);
}

DWORD vmSaveThreadID = 0;

void SaveOptimization::Install()
{
    {  // slow saving for manual saves for safety
		REL::Relocation<LPVOID>save{ REL::RelocationID(34818, 35727) };
		MH_CreateHook(save.get(), Save, (LPVOID*)&_Save);
    }
    
    
    {  //Multithrad VM Save
        //SaveVM is hooked in InstallVMHook, the VM doesn't exist yet
        REL::Relocation<LPVOID>savegame{ RELOCATION_ID(34676, 35599) };
        MH_CreateHook(savegame.get(), SaveGame, (LPVOID*)&_SaveGame);

        REL::Relocation<LPVOID>ensurecap{ RELOCATION_ID(19760, 20154) }; //buffer growth
        MH_CreateHook(ensurecap.get(), EnsureCapacity, (LPVOID*)&_EnsureCapacity);
    }
    
    {   //Stringtable caching
	    REL::Relocation<LPVOID>dtorstrtable{ RELOCATION_ID(98106, 104829), REL::VariantOffset(0xAF2, 0xAE8, 0)};
		_UnloadStringTable = SKSE::GetTrampoline().write_call<5>(dtorstrtable.address(), UnloadStringTable);
    
        //Hook ResetState
        REL::Relocation<LPVOID>resetstate{ RELOCATION_ID(98158, 104882) };
		MH_CreateHook(resetstate.get(), ResetState, (LPVOID*)&_ResetState);
        
        //Hook WritableStringTable::SaveGame
		REL::Relocation<LPVOID>strsavegame{ RELOCATION_ID(97947, 104679)};
		MH_CreateHook(strsavegame.get(), StringTableSaveGame, nullptr);
        
        //Hook WriteStrings
		REL::Relocation<LPVOID>writestr1{ RELOCATION_ID(97948, 104680) };
		REL::Relocation<LPVOID>writestr2{ RELOCATION_ID(97949, 104681) };
        REL::Relocation<LPVOID>writestr3{ RELOCATION_ID(97950, 104682) };
		MH_CreateHook(writestr1.get(), WriteString, nullptr);
        MH_CreateHook(writestr2.get(), WriteString, nullptr);
        MH_CreateHook(writestr3.get(), WriteString, nullptr);
        //Put off lifting typetable first, focus on stringtable caching
    }

    {// Fix a race condition crash
		REL::Relocation<LPVOID>insertformid{ RELOCATION_ID(34634, 35554) };
        MH_CreateHook(insertformid.get(), InsertFormID, (LPVOID*)&_InsertFormID);
    }

    SKSE::GetMessagingInterface()->RegisterListener([](SKSE::MessagingInterface::Message* msg) {
        if (msg->type == SKSE::MessagingInterface::kNewGame) {
            ResetCaches();
        }
        else if (msg->type == SKSE::MessagingInterface::kDataLoaded) {
            if (!InstallVMHook()) {
                //The other hooks write broken saves without this one
                logger::critical("Failed to hook the VM's SaveGame, save optimization is disabled");
                MH_DisableHook(MH_ALL_HOOKS);
            }
        }
	});
}

//Hooks through the vtable because Open Papyrus replaces the VM and its SaveGame
bool SaveOptimization::InstallVMHook()
{
    auto&& vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();
    if (!vm) return false;

    auto&& vtable = *reinterpret_cast<LPVOID**>(static_cast<RE::BSScript::IVMSaveLoadInterface*>(vm));
    auto target = vtable[1]; //SaveGame

    auto status = MH_CreateHook(target, SaveVM, reinterpret_cast<LPVOID*>(&_SaveVM));
    if (status == MH_OK) status = MH_EnableHook(target);
    if (status != MH_OK) {
        logger::error("MinHook error: {}", MH_StatusToString(status));
        return false;
    }

    HMODULE owner = nullptr;
    char ownerPath[MAX_PATH]{};
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, static_cast<LPCSTR>(target), &owner);
    GetModuleFileNameA(owner, ownerPath, MAX_PATH);
    logger::info("Hooked the VM's SaveGame at {} in {}", target, ownerPath);

    return true;
}

void SaveOptimization::ResetCaches()
{
    StringTableCache.clear();
	StringTableCacheLookup.clear();
	StringTableCache.push_back(""); //Empty string is always 0 in ida
	StringTableCacheLookup.emplace("", 0);
}

//Caller must free startPtr
RE::BSStorage::WriteBuffer SaveOptimization::SerializeVM() {
    vmSaveThreadID = GetCurrentThreadId();

    char svWrapperSpace[0x38]{};
    char fileStrSpace[0xBE8]{};
    RE::SaveStorageWrapper* svWrapper = Ctor(&svWrapperSpace, reinterpret_cast<RE::Win32FileType*>(&fileStrSpace), 64 * 1024 * 1024);

    auto writer = RE::VTABLE_SkyrimScript__SaveFileHandleReaderWriter[0].address();

    auto&& vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();

    if (!_SaveVM(static_cast<RE::BSScript::IVMSaveLoadInterface*>(vm), svWrapper, reinterpret_cast<RE::SkyrimScript::SaveFileHandleReaderWriter*>(&writer), false))
        logger::warn("The VM's SaveGame reported a failure");

    RE::BSStorage::WriteBuffer result = *svWrapper->buffer;

    Dtor(svWrapper);

    vmSaveThreadID = 0;
    return result;
}

bool SaveOptimization::SaveVM(RE::BSScript::IVMSaveLoadInterface* thiz, RE::SaveStorageWrapper* save, RE::SkyrimScript::SaveFileHandleReaderWriter* writer, bool bForceResetState) {
    
    //Can't fall back to the original, the hooked string table writes nothing
    auto&& writebuf = vmSave.valid() ? vmSave.get() : SerializeVM();

  //  { //Field Testing
  //      char svWrapperSpace[0x38]{};
  //      char fileStrSpace[0xBE8]{};
  //      RE::SaveStorageWrapper* svWrapper = Ctor(&svWrapperSpace, (RE::Win32FileType*)&fileStrSpace, 64 * 1024 * 1024);
  //      auto&& buf = svWrapper->buffer;

  //      _SaveVM(thiz, svWrapper, writer, bForceResetState);

  //      std::ofstream multi("multi.seamlesssaving"), orig("orig.seamlesssaving");
		//multi.write((char*)writebuf.startPtr, (std::streamsize)writebuf.size);
		//orig.write((char*)buf->startPtr, (std::streamsize)buf->size);

  //      auto ptr = buf->startPtr;
  //      Dtor(svWrapper);
  //      free(ptr);
  //  }

    save->bWriteToBuffer = false;
    save->Write(2, (std::byte*)writebuf.startPtr); //Version NUM

    //Saving Stringtable
    uint32_t count = StringTableCache.size();
    save->Write(4, (std::byte*)&count);
    for (auto&& str : StringTableCache) {
        uint16_t len = str.length();
        save->Write(2, (std::byte*)&len);
        if (len > 0) save->Write(len, (std::byte*)str.data());
    }
    //Rest of Data
    save->Write((uint64_t)writebuf.curPtr - (uint64_t)writebuf.startPtr - 2, (std::byte*)writebuf.startPtr + 2);
    save->bWriteToBuffer = true;

    free(writebuf.startPtr);
    return true;
}

void SaveOptimization::SaveGame(RE::BGSSaveLoadGame* thiz, RE::Win32FileType* fileStream) {
    if (vmSave.valid()) free(vmSave.get().startPtr); //Unused result from the last save

    //Open Papyrus can crash if its SaveGame runs while scripts are active
    auto&& vm = RE::BSScript::Internal::VirtualMachine::GetSingleton();
    if (!vm || !vm->IsCompletelyFrozen()) {
        logger::info("The VM is not frozen, skipping the background VM save");
        return _SaveGame(thiz, fileStream);
    }

    auto promise = std::make_shared<std::promise<RE::BSStorage::WriteBuffer>>();
    vmSave = promise->get_future();

    //thiz->formIDMap.unk00.reserve()

    std::thread([promise] {
        promise->set_value(SerializeVM());
    }).detach();

    return _SaveGame(thiz, fileStream);
}

RE::BSStorageDefs::ErrorCode SaveOptimization::EnsureCapacity(RE::SaveStorageWrapper* thiz, unsigned __int64 size) {
    if(GetCurrentThreadId() != vmSaveThreadID) return _EnsureCapacity(thiz, size);
    
    auto&& writebuf = thiz->buffer;
    size_t used = (uint64_t)writebuf->curPtr - (uint64_t)writebuf->startPtr;
    size_t available = writebuf->size - used;

    if (available < size) {
        size_t newSize = writebuf->size;
        while (newSize - used < size) {
            newSize *= 2;
        }

        void* newBuf = malloc(newSize);
        if (!newBuf) {
			logger::critical("Failed to allocate memory for save buffer expansion. Requested size: {} bytes", newSize);
			*((volatile int*)0xDEAD0001) = 0; //Force a crash to avoid corrupting save data, should be visible in crash logs as well
            return (RE::BSStorageDefs::ErrorCode)1;
        }

        memcpy(newBuf, writebuf->startPtr, used);
        free(writebuf->startPtr);

        writebuf->startPtr = newBuf;
        writebuf->curPtr = (char*)newBuf + used;
        writebuf->size = newSize;
    }
	return (RE::BSStorageDefs::ErrorCode)0;
}

void SaveOptimization::UnloadStringTable(RE::BSScript::ReadableStringTable* thiz)
{
    ResetCaches();
    StringTableCacheLookup.reserve(thiz->entries->size() * 1.5);
	StringTableCache.reserve(thiz->entries->size() * 1.5);

    for (auto&& it : *thiz->entries) {
        RE::BSFixedString str = std::move(it.convertedString);
        if (str.empty())
            //if(it.originalData != nullptr) str = it.originalData;
            //else continue;
            continue;
        
        StringTableCacheLookup.emplace(str.data(), StringTableCache.size());
        StringTableCache.push_back(std::move(str));
    }
    
    return _UnloadStringTable(thiz);
}

void SaveOptimization::ResetState(RE::BSScript::Internal::VirtualMachine* thiz) {
	thiz->arrayCount = thiz->arrays.size();

    if (!thiz->writeableTypeTable.typeTable) {
        auto&& scrapheap = RE::MemoryManager::GetSingleton()->GetThreadScrapHeap();
        void* rawMem = scrapheap->Allocate(0x38, 8);
        *(RE::ScrapHeap**)rawMem = scrapheap;

        auto* table = (RE::BSTScrapHashMap<RE::BSFixedString, RE::BSTSmartPointer<RE::BSScript::ObjectTypeInfo>>*)((char*)rawMem + 0x8);
        static_assert(sizeof(*table) == 0x30); //Must fit the allocation above
        std::construct_at(table);

        thiz->writeableTypeTable.typeTable = table;
    }
    auto&& typeTable = thiz->writeableTypeTable.typeTable;
	typeTable->clear();
	typeTable->reserve(thiz->objectTypeMap.size());
    thiz->scriptCount = 0;
    for (auto&& obj : thiz->attachedScripts) {
        for (auto&& script : obj.second) {
            auto typeInfo = script->type;
            while (typeInfo != nullptr) {
                auto&& ins = typeTable->insert({ typeInfo->name, typeInfo });
				if (ins.second == false) break;
                typeInfo = typeInfo->parentTypeInfo;
            }
			thiz->scriptCount++;
        }
    }
    for (auto&& obj : thiz->objectsAwaitingCleanup) {
        auto typeInfo = obj->type;
        while (typeInfo != nullptr) {
			auto&& ins = typeTable->insert({ typeInfo->name, typeInfo });
            if (ins.second == false) break;
			typeInfo = typeInfo->parentTypeInfo;
        }
    }
    
    return;
}

bool SaveOptimization::StringTableSaveGame(RE::BSScript::WritableStringTable* thiz, RE::SaveStorageWrapper* save)
{
    return true;
}

bool SaveOptimization::WriteString(RE::BSScript::WritableStringTable* thiz, RE::SaveStorageWrapper* save, RE::detail::BSFixedString<char>* scriptName)
{
	if (!scriptName || !scriptName->data()) return false;
    
    auto&& it = StringTableCacheLookup.try_emplace(scriptName->data(), StringTableCache.size());
    if (it.second) {
        StringTableCache.push_back(*scriptName);
		//logger::info("Cache Miss: {} : {}", scriptName->data(), it.first->second);
    }
	//else logger::info("Cache Hit: {} : {}", scriptName->data(), it.first->second);

	if (thiz->indexSize.underlying() == 1) return save->Write(4, reinterpret_cast<const std::byte*>(&it.first->second)) == (RE::BSStorageDefs::ErrorCode)0;
    else {
		const uint16_t id = static_cast<uint16_t>(it.first->second);
        return save->Write(2, reinterpret_cast<const std::byte*>(&id)) == (RE::BSStorageDefs::ErrorCode)0;
    }
}

std::atomic_flag formIDLock = ATOMIC_FLAG_INIT;

unsigned int SaveOptimization::InsertFormID(RE::BGSSaveLoadFormIDMap* thiz, RE::FormID formID)
{
    while (formIDLock.test_and_set(std::memory_order_acquire)) {
        _mm_pause();
    }

    uint32_t result = _InsertFormID(thiz, formID);

    formIDLock.clear(std::memory_order_release);
    return result;
}

bool SaveOptimization::Save(RE::BGSSaveLoadManager* thiz, unsigned int type, unsigned int a3, char* a4)
{
    if (type == 2) { //Manual Save
		MH_DisableHook(MH_ALL_HOOKS);
        bool saved = _Save(thiz, type, a3, a4); //The game retries on false
        MH_EnableHook(MH_ALL_HOOKS);
        return saved;
    }
    return _Save(thiz, type, a3, a4);
}

