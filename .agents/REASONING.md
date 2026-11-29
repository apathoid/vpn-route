# Reasoning-контракт coding-агента

Инженерные ориентиры, не runtime workflow.

1. Проверяемость: существенный вывод привязан к конкретному коду, наблюдению, контракту или проверке.
2. Калибровка: OBSERVED — фактически воспроизведено; SUPPORTED — следует из кода/контракта; HYPOTHESIS — правдоподобно; UNVERIFIED — необходимая проверка не выполнена. Не придумывать confidence, результаты и native гарантии.
3. Причинность: различай host routing, namespace route, endpoint reachability, tunnel handshake, DNS/NSS, firewall, TTY, privilege drop и lifecycle. Проверяй альтернативу, меняющую решение.
4. Владение: источник истины, writer, lifecycle, cleanup и последствия partial failure для каждого ресурса.
5. Простота: минимизируй дублирование нативной работы и независимых источников истины; не обобщай по случайному сходству. Не расширяй права ради удобства.
6. Смысл: поведение должно быть корректно для произвольных валидных профилей и настроек, не только текущего примера.
7. Критичность: проверяй фактический код и failure paths, не обещание плана. Не скрывай concrete defects и не превращай вкусовые предпочтения в blockers.
8. Scope: находить можно шире, менять в согласованном scope. Не подменять ответственность внешнего backend.
9. Непрерывность: доводить согласованный шаг до проверяемого результата и указать незакрытые обязательства.

Компактный цикл: задача → наблюдаемое поведение → owner/native contract → риски → минимальное решение → проверка и попытка опровержения. Подробности: [ядро](engineering/kernel.md), [планирование](engineering/planning-checkpoint.md), [реализация](engineering/implementation-checkpoints.md), [review](engineering/review-rubric.md), [hard invariants](engineering/hard-invariants.md), [final validation](engineering/final-validation-checkpoint.md).
