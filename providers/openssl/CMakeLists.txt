cmake_minimum_required(VERSION 3.16)
project(ace_provider C)

if(NOT ACE_FFI_LIBRARY)
    message(FATAL_ERROR "ACE_FFI_LIBRARY is required")
endif()
if(NOT OPENSSL_ROOT_DIR)
    message(FATAL_ERROR "OPENSSL_ROOT_DIR is required")
endif()

find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)

add_library(ace_provider MODULE
    src/provider.c
    src/key.c
    src/store_uri.c
    src/keymgmt.c
    src/signature.c
    src/sigdigest.c
    src/kem.c
    src/keyexch.c)

set_target_properties(ace_provider PROPERTIES
    PREFIX ""
    C_VISIBILITY_PRESET default
    POSITION_INDEPENDENT_CODE ON)

if(APPLE)
    set_target_properties(ace_provider PROPERTIES SUFFIX ".dylib")
else()
    set_target_properties(ace_provider PROPERTIES SUFFIX ".so")
endif()

target_include_directories(ace_provider PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../../crates/ace-ffi/include)

target_link_libraries(ace_provider PRIVATE OpenSSL::Crypto Threads::Threads ${ACE_FFI_LIBRARY})

if(ACE_FFI_DIR)
    if(APPLE)
        set_target_properties(ace_provider PROPERTIES
            BUILD_RPATH "${ACE_FFI_DIR}"
            INSTALL_RPATH "@loader_path")
    else()
        set_target_properties(ace_provider PROPERTIES
            BUILD_RPATH "${ACE_FFI_DIR}"
            INSTALL_RPATH "$ORIGIN")
    endif()
endif()

if(NOT MSVC)
    target_compile_options(ace_provider PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

install(TARGETS ace_provider LIBRARY DESTINATION lib)
