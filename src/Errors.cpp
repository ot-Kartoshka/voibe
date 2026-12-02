#include "Errors.hpp"

std::string_view error_to_string( Error err ) {
    switch ( err ) {
    case Error::InvalidInput:
        return "порожній ввід або відсутній аргумент";
    case Error::ParseError:
        return "очікується dec, 0xHEX або 0bBIN";
    case Error::NotANumber:
        return "некоректний символ у числі";
    case Error::InvalidBitLength:
        return "некоректна бітова довжина";
    case Error::InvalidInterval:
        return "некоректний інтервал пошуку";
    case Error::PrimeNotFound:
        return "просте число не знайдено за відведену кількість спроб";
    case Error::NoInverse:
        return "оберненого за модулем не існує";
    case Error::InvalidPrimes:
        return "p і q мають бути різними простими виду 4k+3";
    case Error::OutOfRange:
        return "число поза межами [0, n-1]";
    case Error::MessageTooLong:
        return "повідомлення не вміщується у відведені l-10 байтів";
    case Error::FormatInvalid:
        return "після розшифрування байти форматування пошкоджені";
    case Error::NotQuadraticResidue:
        return "форматоване повідомлення не є квадратичним лишком за модулем n";
    case Error::SignatureInvalid:
        return "підпис не проходить перевірку";
    case Error::RootNotFound:
        return "серед чотирьох коренів не знайдено жодного з коректними c1, c2";
    case Error::FileReadError:
        return "помилка читання файлу";
    case Error::FileWriteError:
        return "помилка запису файлу";
    case Error::InvalidKey:
        return "некоректний ключ";
    case Error::AttackFailed:
        return "атаку не вдалося завершити за відведену кількість спроб";
    default:
        return "невідома помилка";
    }
}