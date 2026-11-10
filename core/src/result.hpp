#pragma once
// Result<T, E> — the only error channel (spec C1). E defaults to std::string.
#include <string>
#include <utility>
#include <variant>

namespace aw {

struct Unit {};

template <class T, class E = std::string> class Result {
public:
  [[nodiscard]] static Result ok(T value) {
    return Result(std::in_place_index<0>, std::move(value));
  }
  [[nodiscard]] static Result err(E error) {
    return Result(std::in_place_index<1>, std::move(error));
  }

  [[nodiscard]] bool is_ok() const { return v_.index() == 0; }
  [[nodiscard]] const T &value() const { return std::get<0>(v_); }
  [[nodiscard]] T &value() { return std::get<0>(v_); }
  [[nodiscard]] const E &error() const { return std::get<1>(v_); }

private:
  template <std::size_t I, class V>
  Result(std::in_place_index_t<I> tag, V &&v) : v_(tag, std::forward<V>(v)) {}
  std::variant<T, E> v_;
};

using Status = Result<Unit>;

} // namespace aw
