find_package(GTest REQUIRED)
include(GoogleTest)

# Tests use short aggregate initialisers on purpose.
if(NOT MSVC)
  add_compile_options(-Wno-missing-field-initializers)
endif()

add_executable(sentinel_tests
  unit/test_events.cpp unit/test_detection.cpp unit/test_ml_ai.cpp
  integration/test_scenarios.cpp security/test_security.cpp)
target_link_libraries(sentinel_tests PRIVATE sentinel_core GTest::gtest_main)
target_compile_definitions(sentinel_tests PRIVATE SENTINEL_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
gtest_discover_tests(sentinel_tests DISCOVERY_TIMEOUT 60)

if(SENTINEL_BUILD_GUI)
  add_executable(sentinel_ui_tests integration/test_ui.cpp integration/test_ui_workflows.cpp)
  target_compile_definitions(sentinel_ui_tests PRIVATE SENTINEL_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
  target_link_libraries(sentinel_ui_tests PRIVATE sentinel_ui GTest::gtest)
  add_test(NAME ui COMMAND sentinel_ui_tests)
  set_tests_properties(ui PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 120)
endif()
